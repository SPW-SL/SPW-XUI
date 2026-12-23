# Stage 1: Build static CGO-free Go binary
FROM golang:1.23-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/spw-ui ./cmd/spw-ui

# Stage 2: Minimal Alpine runtime with Xray-core auto-bootstrap
FROM alpine:3.20
RUN apk add --no-cache ca-certificates tzdata bash curl socat
WORKDIR /usr/local/spw-ui
COPY --from=builder /out/spw-ui /usr/local/spw-ui/spw-ui
COPY scripts/spw-ui.sh /usr/bin/spw-ui
RUN chmod +x /usr/local/spw-ui/spw-ui /usr/bin/spw-ui && \
    mkdir -p /etc/spw-ui /usr/local/spw-ui/bin /var/log/spw-ui && \
    /usr/local/spw-ui/spw-ui xray-install --version latest

VOLUME ["/etc/spw-ui", "/var/log/spw-ui"]
EXPOSE 2053

ENTRYPOINT ["/usr/local/spw-ui/spw-ui", "run"]
