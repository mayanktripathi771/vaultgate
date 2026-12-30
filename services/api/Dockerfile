FROM golang:1.22-alpine AS builder

WORKDIR /src
RUN apk add --no-cache ca-certificates git

COPY go.mod ./
COPY . .
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/vaultgate-api ./cmd/server

FROM alpine:3.20

RUN apk add --no-cache ca-certificates wget \
    && adduser -D -H -s /sbin/nologin appuser

COPY --from=builder /out/vaultgate-api /usr/local/bin/vaultgate-api

USER appuser
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/vaultgate-api"]
