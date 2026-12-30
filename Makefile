.PHONY: help up down logs restart ps test test-api test-scanner test-web lint build-cli tf-validate

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-16s\033[0m %s\n", $$1, $$2}'

up: ## Start LocalStack, Go API, Python DLP scanner, and Web UI
	docker compose up --build -d
	@echo "VaultGate Web: http://localhost:5173"
	@echo "VaultGate API: http://localhost:8080"

down: ## Stop all containers and remove orphans
	docker compose down --remove-orphans

logs: ## Tail logs from all services
	docker compose logs -f

restart: ## Rebuild and restart services
	docker compose up --build -d --force-recreate

ps: ## Show running container status
	docker compose ps

test: test-scanner test-api test-web ## Run all test suites and checks

test-scanner: ## Run Python DLP scanner unit tests
	cd services/scanner && python3 -m pytest -v

test-api: ## Run Go API and CLI unit tests with race detector
	cd services/api && go test -race -v ./...
	cd cli/vaultgate && go test -race -v ./...

test-web: ## Typecheck and build the TypeScript frontend
	cd web && npm run typecheck && npm run build

lint: ## Run linters across Python, Go, and TypeScript
	cd services/scanner && python3 -m ruff check scanner tests
	cd services/api && go vet ./...
	cd cli/vaultgate && go vet ./...
	cd web && npm run lint

build-cli: ## Build the Unix-friendly vaultgate CLI binary
	cd cli/vaultgate && go build -o bin/vaultgate ./cmd/vaultgate

tf-validate: ## Format-check and validate Terraform modules
	cd infra/terraform && terraform fmt -check -recursive && terraform init -backend=false && terraform validate
