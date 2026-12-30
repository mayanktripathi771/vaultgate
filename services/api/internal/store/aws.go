package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/feature/dynamodb/attributevalue"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	ddbtypes "github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/sqs"

	"github.com/vaultgate/api/internal/config"
	"github.com/vaultgate/api/internal/model"
)

// AWSClients aggregates DynamoDB, S3 (internal + public presigner), and SQS adapters.
type AWSClients struct {
	ddb         *dynamodb.Client
	s3          *s3.Client
	presignS3   *s3.PresignClient
	sqs         *sqs.Client
	bucket      string
	sharesTable string
	auditTable  string
	queueURL    string
}

func NewAWSClients(ctx context.Context, cfg config.Config) (*AWSClients, error) {
	opts := []func(*awsconfig.LoadOptions) error{
		awsconfig.WithRegion(cfg.AWSRegion),
	}
	if cfg.AWSEndpointURL != "" {
		// Use LocalStack static credentials when pointing at a custom local endpoint.
		opts = append(opts, awsconfig.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider("test", "test", ""),
		))
	}

	awsCfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("load aws config: %w", err)
	}

	ddb := dynamodb.NewFromConfig(awsCfg, func(o *dynamodb.Options) {
		if cfg.AWSEndpointURL != "" {
			o.BaseEndpoint = aws.String(cfg.AWSEndpointURL)
		}
	})

	s3Internal := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.AWSEndpointURL != "" {
			o.BaseEndpoint = aws.String(cfg.AWSEndpointURL)
			o.UsePathStyle = true
		}
	})

	// Presign URLs using the browser-reachable endpoint (e.g. http://localhost:4566 for LocalStack).
	presignEndpoint := cfg.AWSPublicEndpointURL
	if presignEndpoint == "" {
		presignEndpoint = cfg.AWSEndpointURL
	}
	s3Public := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if presignEndpoint != "" {
			o.BaseEndpoint = aws.String(presignEndpoint)
			o.UsePathStyle = true
		}
	})

	sqsClient := sqs.NewFromConfig(awsCfg, func(o *sqs.Options) {
		if cfg.AWSEndpointURL != "" {
			o.BaseEndpoint = aws.String(cfg.AWSEndpointURL)
		}
	})

	return &AWSClients{
		ddb:         ddb,
		s3:          s3Internal,
		presignS3:   s3.NewPresignClient(s3Public),
		sqs:         sqsClient,
		bucket:      cfg.S3Bucket,
		sharesTable: cfg.DynamoDBSharesTable,
		auditTable:  cfg.DynamoDBAuditTable,
		queueURL:    cfg.SQSScanQueueURL,
	}, nil
}

func (a *AWSClients) Create(ctx context.Context, share model.Share) error {
	item, err := attributevalue.MarshalMap(share)
	if err != nil {
		return err
	}
	_, err = a.ddb.PutItem(ctx, &dynamodb.PutItemInput{
		TableName:           aws.String(a.sharesTable),
		Item:                item,
		ConditionExpression: aws.String("attribute_not_exists(share_id)"),
	})
	return err
}

func (a *AWSClients) Get(ctx context.Context, shareID string) (model.Share, error) {
	out, err := a.ddb.GetItem(ctx, &dynamodb.GetItemInput{
		TableName: aws.String(a.sharesTable),
		Key: map[string]ddbtypes.AttributeValue{
			"share_id": &ddbtypes.AttributeValueMemberS{Value: shareID},
		},
	})
	if err != nil {
		return model.Share{}, err
	}
	if len(out.Item) == 0 {
		return model.Share{}, ErrNotFound
	}
	var share model.Share
	if err := attributevalue.UnmarshalMap(out.Item, &share); err != nil {
		return model.Share{}, err
	}
	share.PopulateComputed()
	return share, nil
}

func (a *AWSClients) ListByOwner(ctx context.Context, ownerID string) ([]model.Share, error) {
	out, err := a.ddb.Query(ctx, &dynamodb.QueryInput{
		TableName:              aws.String(a.sharesTable),
		IndexName:              aws.String("owner_id-created_at-index"),
		KeyConditionExpression: aws.String("owner_id = :owner"),
		ExpressionAttributeValues: map[string]ddbtypes.AttributeValue{
			":owner": &ddbtypes.AttributeValueMemberS{Value: ownerID},
		},
		ScanIndexForward: aws.Bool(false),
	})
	if err != nil {
		return nil, err
	}
	shares := make([]model.Share, 0, len(out.Items))
	for _, item := range out.Items {
		var s model.Share
		if err := attributevalue.UnmarshalMap(item, &s); err != nil {
			return nil, err
		}
		s.PopulateComputed()
		shares = append(shares, s)
	}
	return shares, nil
}

func (a *AWSClients) UpdateStatus(ctx context.Context, shareID string, status model.ShareStatus) error {
	_, err := a.ddb.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: aws.String(a.sharesTable),
		Key: map[string]ddbtypes.AttributeValue{
			"share_id": &ddbtypes.AttributeValueMemberS{Value: shareID},
		},
		UpdateExpression:    aws.String("SET #s = :status"),
		ConditionExpression: aws.String("attribute_exists(share_id)"),
		ExpressionAttributeNames: map[string]string{
			"#s": "status",
		},
		ExpressionAttributeValues: map[string]ddbtypes.AttributeValue{
			":status": &ddbtypes.AttributeValueMemberS{Value: string(status)},
		},
	})
	var ccf *ddbtypes.ConditionalCheckFailedException
	if errors.As(err, &ccf) {
		return ErrNotFound
	}
	return err
}

// IncrementDownloadAtomic enforces status, TTL expiry, and max_downloads in a single DynamoDB write.
func (a *AWSClients) IncrementDownloadAtomic(ctx context.Context, shareID string, nowEpoch int64) (model.Share, error) {
	out, err := a.ddb.UpdateItem(ctx, &dynamodb.UpdateItemInput{
		TableName: aws.String(a.sharesTable),
		Key: map[string]ddbtypes.AttributeValue{
			"share_id": &ddbtypes.AttributeValueMemberS{Value: shareID},
		},
		UpdateExpression: aws.String("SET download_count = download_count + :inc"),
		ConditionExpression: aws.String(
			"#s = :ready AND expires_at > :now AND (policy.max_downloads = :zero OR download_count < policy.max_downloads)",
		),
		ExpressionAttributeNames: map[string]string{
			"#s": "status",
		},
		ExpressionAttributeValues: map[string]ddbtypes.AttributeValue{
			":inc":   &ddbtypes.AttributeValueMemberN{Value: "1"},
			":ready": &ddbtypes.AttributeValueMemberS{Value: string(model.StatusReady)},
			":now":   &ddbtypes.AttributeValueMemberN{Value: fmt.Sprintf("%d", nowEpoch)},
			":zero":  &ddbtypes.AttributeValueMemberN{Value: "0"},
		},
		ReturnValues: ddbtypes.ReturnValueAllNew,
	})
	if err != nil {
		var ccf *ddbtypes.ConditionalCheckFailedException
		if errors.As(err, &ccf) {
			existing, getErr := a.Get(ctx, shareID)
			if getErr != nil {
				return model.Share{}, getErr
			}
			if existing.Status == model.StatusReady &&
				existing.ExpiresAt > nowEpoch &&
				existing.Policy.MaxDownloads > 0 &&
				existing.DownloadCount >= existing.Policy.MaxDownloads {
				return model.Share{}, ErrDownloadLimitExceeded
			}
			return model.Share{}, ErrShareUnavailable
		}
		return model.Share{}, err
	}

	var updated model.Share
	if err := attributevalue.UnmarshalMap(out.Attributes, &updated); err != nil {
		return model.Share{}, err
	}
	updated.PopulateComputed()
	return updated, nil
}

func (a *AWSClients) Append(ctx context.Context, event model.AuditEvent) error {
	item, err := attributevalue.MarshalMap(event)
	if err != nil {
		return err
	}
	_, err = a.ddb.PutItem(ctx, &dynamodb.PutItemInput{
		TableName: aws.String(a.auditTable),
		Item:      item,
	})
	return err
}

func (a *AWSClients) ListByShare(ctx context.Context, shareID string) ([]model.AuditEvent, error) {
	out, err := a.ddb.Query(ctx, &dynamodb.QueryInput{
		TableName:              aws.String(a.auditTable),
		KeyConditionExpression: aws.String("share_id = :sid"),
		ExpressionAttributeValues: map[string]ddbtypes.AttributeValue{
			":sid": &ddbtypes.AttributeValueMemberS{Value: shareID},
		},
		ScanIndexForward: aws.Bool(false),
	})
	if err != nil {
		return nil, err
	}
	events := make([]model.AuditEvent, 0, len(out.Items))
	for _, item := range out.Items {
		var ev model.AuditEvent
		if err := attributevalue.UnmarshalMap(item, &ev); err != nil {
			return nil, err
		}
		events = append(events, ev)
	}
	return events, nil
}

func (a *AWSClients) PresignPut(ctx context.Context, key, contentType string, ttl time.Duration) (string, error) {
	input := &s3.PutObjectInput{
		Bucket: aws.String(a.bucket),
		Key:    aws.String(key),
	}
	if strings.TrimSpace(contentType) != "" {
		input.ContentType = aws.String(contentType)
	}
	req, err := a.presignS3.PresignPutObject(ctx, input, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

func (a *AWSClients) PresignGet(ctx context.Context, key, downloadName string, ttl time.Duration) (string, error) {
	disposition := fmt.Sprintf(`attachment; filename="%s"`, sanitizeHeaderFilename(downloadName))
	req, err := a.presignS3.PresignGetObject(ctx, &s3.GetObjectInput{
		Bucket:                     aws.String(a.bucket),
		Key:                        aws.String(key),
		ResponseContentDisposition: aws.String(disposition),
	}, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", err
	}
	return req.URL, nil
}

func (a *AWSClients) HeadObject(ctx context.Context, key string) (int64, error) {
	out, err := a.s3.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(a.bucket),
		Key:    aws.String(key),
	})
	if err != nil {
		return 0, err
	}
	return aws.ToInt64(out.ContentLength), nil
}

func (a *AWSClients) DeleteObject(ctx context.Context, key string) error {
	_, err := a.s3.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(a.bucket),
		Key:    aws.String(key),
	})
	return err
}

func (a *AWSClients) EnqueueScan(ctx context.Context, job model.ScanJob) error {
	body, err := json.Marshal(job)
	if err != nil {
		return err
	}
	_, err = a.sqs.SendMessage(ctx, &sqs.SendMessageInput{
		QueueUrl:    aws.String(a.queueURL),
		MessageBody: aws.String(string(body)),
	})
	return err
}

func sanitizeHeaderFilename(name string) string {
	cleaned := strings.ReplaceAll(name, `"`, "")
	cleaned = strings.ReplaceAll(cleaned, "\r", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	if cleaned == "" {
		return "download"
	}
	return cleaned
}
