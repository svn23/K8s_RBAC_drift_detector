BINARY     := rbacdrift
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS    := -s -w -X main.version=$(VERSION)
IMAGE      ?= ghcr.io/yourorg/rbacdrift
GOFLAGS    := CGO_ENABLED=0

.PHONY: build test lint docker clean kind-up kind-down integration

build:
	$(GOFLAGS) go build -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/

build-all:
	@for os in linux darwin windows; do \
	  for arch in amd64 arm64; do \
	    ext=""; [ "$$os" = "windows" ] && ext=".exe"; \
	    echo "building $$os/$$arch..."; \
	    $(GOFLAGS) GOOS=$$os GOARCH=$$arch go build \
	      -ldflags="$(LDFLAGS)" \
	      -o dist/$(BINARY)-$$os-$$arch$$ext ./cmd/; \
	  done; \
	done

test:
	go test -race -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

lint:
	golangci-lint run ./...

docker:
	docker build \
	  --build-arg VERSION=$(VERSION) \
	  -t $(IMAGE):$(VERSION) \
	  -t $(IMAGE):latest .

# Spin up a local kind cluster for integration testing
kind-up:
	kind create cluster --name rbacdrift-dev
	kubectl apply -f deploy/cronjob.yaml

kind-down:
	kind delete cluster --name rbacdrift-dev

# Run a baseline + scan against the current kubeconfig context
integration: build
	./$(BINARY) baseline capture --db /tmp/rbacdrift-test.db
	./$(BINARY) scan --policy --db /tmp/rbacdrift-test.db
	rm -f /tmp/rbacdrift-test.db

clean:
	rm -f $(BINARY) coverage.out
	rm -rf dist/
