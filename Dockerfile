# aigate: single binary serving the MCP layer (:8080, opt-in via MCP_TOKEN),
# the data plane (:9090, internal) and the admin plane (:9091, internal).
# Only the MCP and admin ports are ever published, and only on the host's
# loopback, in front of a TLS reverse proxy.
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG TARGETOS=linux
ARG TARGETARCH=amd64
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -trimpath -ldflags="-s -w" -o /out/aigate ./cmd/aigate

FROM alpine:3.20
RUN apk add --no-cache ca-certificates \
    && addgroup -g 65532 -S aigate \
    && adduser -u 65532 -S aigate -G aigate \
    && mkdir -p /var/lib/ssh-gateway /etc/ssh-gateway \
    && chown -R aigate:aigate /var/lib/ssh-gateway /etc/ssh-gateway
COPY --from=build /out/aigate /usr/local/bin/aigate
# The process runs as the unprivileged "aigate" user; keep the root fs read-only.
# Enable the MCP layer with MCP_TOKEN (+ GATEWAY_TOKEN, a principal token);
# GATEWAY_URL may stay unset: it is derived from the data listen address.
USER aigate
EXPOSE 8080 9091
ENTRYPOINT ["/usr/local/bin/aigate", "-config", "/etc/ssh-gateway/config.yaml"]
