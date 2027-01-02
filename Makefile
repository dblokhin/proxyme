ifneq (,$(wildcard .env))
    include .env
    export $(shell sed 's/=.*//' .env)
endif

GO ?= go
GOBUILD = $(GO) build
GOCLEAN = $(GO) clean
GOTEST = $(GO) test
GOGET = $(GO) get
BINARY_NAME = proxyme
GOLANGCI_LINT_VERSION := v2.16.0
BIN_DIR := $(shell go env GOPATH)/bin

test:
	$(GOTEST) -cover -count=1 ./...

fmt:
	$(GO) fmt ./...

lint:
	$(GO) vet ./...
	$(BIN_DIR)/golangci-lint run ./...

godoc:
	$(BIN_DIR)/godoc -http :6060

deps-lint:
	@curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/$(GOLANGCI_LINT_VERSION)/install.sh | sh -s -- -b $(BIN_DIR) $(GOLANGCI_LINT_VERSION)

deps: deps-lint
	@go install -v golang.org/x/tools/cmd/godoc@latest
	@go install github.com/mattn/goveralls@latest

cover:
	goveralls

.PHONY: test fmt lint godoc deps deps-lint cover
