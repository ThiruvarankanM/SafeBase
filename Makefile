.PHONY: build run run-proxy run-mcp run-dashboard test lint clean docker docker-up docker-down

BINARY_PROXY  = bin/safebase-proxy
BINARY_MCP    = bin/safebase-mcp
BINARY_CLI    = bin/safebase
CONFIG        = safebase.yml

build:
	@mkdir -p bin
	go build -ldflags="-s -w" -o $(BINARY_PROXY) ./cmd/proxy
	go build -ldflags="-s -w" -o $(BINARY_MCP)   ./cmd/mcp
	go build -ldflags="-s -w" -o $(BINARY_CLI)   ./cmd/safebase

run-proxy: build
	$(BINARY_PROXY) --config $(CONFIG)

run-mcp: build
	$(BINARY_MCP) --config $(CONFIG)

run-dashboard:
	cd dashboard && npm run dev

test:
	go test ./...

lint:
	go vet ./...
	@which golangci-lint > /dev/null && golangci-lint run || echo "golangci-lint not installed"

clean:
	rm -rf bin/

# Docker

docker:
	docker compose build

docker-up:
	docker compose up -d
	@echo ""
	@echo "SafeBase running:"
	@echo "  Postgres proxy  -> localhost:5433"
	@echo "  MySQL proxy     -> localhost:3307"
	@echo "  Dashboard       -> http://localhost:3000"
	@echo ""

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f

# MCP config snippet
mcp-config:
	@echo ""
	@echo "Add to your Claude Desktop / Cursor config:"
	@echo ""
	@echo '{'
	@echo '  "mcpServers": {'
	@echo '    "safebase": {'
	@echo '      "command": "$(PWD)/bin/safebase-mcp",'
	@echo '      "args": ["--config", "$(PWD)/safebase.yml"]'
	@echo '    }'
	@echo '  }'
	@echo '}'
	@echo ""
