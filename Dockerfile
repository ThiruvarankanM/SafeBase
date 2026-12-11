FROM golang:1.25-alpine AS builder

WORKDIR /app

RUN apk add --no-cache gcc musl-dev

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN go build -ldflags="-s -w" -o /bin/safebase-proxy ./cmd/proxy
RUN go build -ldflags="-s -w" -o /bin/safebase-mcp ./cmd/mcp

# ---

FROM alpine:3.19

RUN apk add --no-cache ca-certificates tzdata

COPY --from=builder /bin/safebase-proxy /bin/safebase-proxy
COPY --from=builder /bin/safebase-mcp /bin/safebase-mcp
COPY safebase.yml /etc/safebase/safebase.yml

EXPOSE 5433 3307

ENTRYPOINT ["/bin/safebase-proxy", "--config", "/etc/safebase/safebase.yml"]
