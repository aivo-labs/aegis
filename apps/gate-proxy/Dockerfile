# =============================================================================
# AEGIS GATE PEP & WAF — GO NATIF + CORAZA OWASP CRS v4 + ANTI-ARTEX (< 35 MB)
# =============================================================================
FROM golang:1.25-alpine AS builder

WORKDIR /build

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags="-s -w" -o aegis-gate ./cmd/gate/main.go

# =============================================================================
# RUNTIME IMAGE (ALPINE MINIMALE)
# =============================================================================
FROM alpine:3.20

RUN apk add --no-cache ca-certificates tzdata

WORKDIR /app

COPY --from=builder /build/aegis-gate /app/aegis-gate
RUN chmod +x /app/aegis-gate

EXPOSE 8000

ENV GATE_PORT=8000

ENTRYPOINT ["/app/aegis-gate"]
