package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/vaultgate/api/internal/model"
)

var (
	ErrInvalidToken = errors.New("invalid token")
	ErrExpiredToken = errors.New("token expired")
)

type claims struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
	Name  string `json:"name"`
	Role  string `json:"role"`
	Iss   string `json:"iss"`
	Iat   int64  `json:"iat"`
	Exp   int64  `json:"exp"`
}

// TokenManager issues and verifies HS256 JWTs using only the Go standard library.
type TokenManager struct {
	secret []byte
	issuer string
	nowFn  func() time.Time
}

func NewTokenManager(secret, issuer string) *TokenManager {
	return &TokenManager{
		secret: []byte(secret),
		issuer: issuer,
		nowFn:  time.Now,
	}
}

func (tm *TokenManager) Issue(principal model.Principal, ttl time.Duration) (string, error) {
	headerJSON, err := json.Marshal(map[string]string{
		"alg": "HS256",
		"typ": "JWT",
	})
	if err != nil {
		return "", err
	}

	now := tm.nowFn().UTC()
	payload := claims{
		Sub:   principal.UserID,
		Email: principal.Email,
		Name:  principal.Name,
		Role:  principal.Role,
		Iss:   tm.issuer,
		Iat:   now.Unix(),
		Exp:   now.Add(ttl).Unix(),
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	encodedHeader := base64.RawURLEncoding.EncodeToString(headerJSON)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := encodedHeader + "." + encodedPayload
	sig := tm.sign(signingInput)
	return signingInput + "." + sig, nil
}

func (tm *TokenManager) Verify(token string) (model.Principal, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return model.Principal{}, ErrInvalidToken
	}

	signingInput := parts[0] + "." + parts[1]
	expectedSig := tm.sign(signingInput)
	if !hmac.Equal([]byte(parts[2]), []byte(expectedSig)) {
		return model.Principal{}, ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return model.Principal{}, ErrInvalidToken
	}

	var c claims
	if err := json.Unmarshal(payloadBytes, &c); err != nil {
		return model.Principal{}, ErrInvalidToken
	}
	if c.Sub == "" || c.Exp <= tm.nowFn().UTC().Unix() {
		return model.Principal{}, ErrExpiredToken
	}

	return model.Principal{
		UserID: c.Sub,
		Email:  c.Email,
		Name:   c.Name,
		Role:   c.Role,
	}, nil
}

func (tm *TokenManager) sign(input string) string {
	mac := hmac.New(sha256.New, tm.secret)
	mac.Write([]byte(input))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
