.PHONY: build test vendor ensure-go

GO := $(shell bash ./scripts/ensure-go.sh)
BIN ?= ./vpsinspect
SOURCE_DATE_EPOCH ?= 0

LDFLAGS := -s -w -buildid=

ensure-go:
	@bash ./scripts/ensure-go.sh >/dev/null

build: ensure-go
	CGO_ENABLED=0 $(GO) build -trimpath -buildvcs=false -mod=vendor \
		-ldflags="$(LDFLAGS)" -o $(BIN) ./cmd/vpsinspect

test: ensure-go
	$(GO) test -race ./...

vendor: ensure-go
	$(GO) mod tidy
	$(GO) mod vendor
	$(GO) mod verify