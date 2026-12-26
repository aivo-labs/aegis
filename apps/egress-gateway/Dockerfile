# =============================================================================
# AEGIS EGRESS GATEWAY — GO NATIF (DNS SINKHOLE + UPSTREAM + ALLOWLIST < 15 MB)
# =============================================================================
FROM golang:1.25-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o aegis-egress ./cmd/egress/main.go

# =============================================================================
# RUNTIME IMAGE (ALPINE MINIMALE)
# =============================================================================
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

COPY --from=builder /build/aegis-egress /app/aegis-egress
RUN chmod +x /app/aegis-egress

EXPOSE 5053/udp
EXPOSE 5053/tcp

ENV EGRESS_LISTEN_PORT=5053

ENTRYPOINT ["/app/aegis-egress"]
