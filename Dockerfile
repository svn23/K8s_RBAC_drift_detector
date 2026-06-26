# syntax=docker/dockerfile:1

ARG GO_VERSION=1.22
ARG VERSION=dev

# ── Build stage ──────────────────────────────────────────────────────────────
FROM golang:${GO_VERSION}-alpine AS builder

ARG VERSION

WORKDIR /src

# Cache dependency download layer separately from source
COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build \
      -ldflags="-s -w -X main.version=${VERSION}" \
      -trimpath \
      -o /rbacdrift \
      ./cmd/

# ── Runtime stage ─────────────────────────────────────────────────────────────
# distroless/static — no shell, no package manager, runs as nonroot (uid 65532)
FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /rbacdrift /rbacdrift

ENTRYPOINT ["/rbacdrift"]
