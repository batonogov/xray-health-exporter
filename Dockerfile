FROM golang:1.27.5-alpine AS builder

WORKDIR /app

# Download dependencies first so they are cached independently of the sources
COPY go.mod go.sum* ./
RUN go mod download

# Copy the sources
COPY . .

# Build a static binary
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w -X main.Version=${VERSION} -X main.Commit=${COMMIT}" -o xray-health-exporter ./cmd/exporter

# Runtime image
FROM alpine:3.25.1

# Pick up fixes published to the Alpine repositories since the base tag was cut (busybox, apk-tools).
RUN apk --no-cache --no-scripts upgrade && \
    apk --no-cache --no-scripts add ca-certificates && \
    addgroup -g 10001 xray && \
    adduser -D -u 10001 -G xray xray

WORKDIR /app

COPY --from=builder --chown=xray:xray /app/xray-health-exporter .

USER xray

EXPOSE 9273

ENTRYPOINT ["./xray-health-exporter"]
