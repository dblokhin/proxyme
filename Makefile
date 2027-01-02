ifneq (,$(wildcard .env))
    include .env
    export $(shell sed 's/=.*//' .env)
endif

GO ?= go
GOBUILD = $(GO) build
GOCLEAN = $(GO) clean
GOTEST = $(GO) test
GOVET = $(GO) vet
GOGET = $(GO) get
BINARY_NAME = proxyme
GOLANGCI_LINT_VERSION := v2.16.0
GOLANGCI_LINT := bin/golangci-lint-$(GOLANGCI_LINT_VERSION)/golangci-lint
BIN_DIR := $(shell go env GOPATH)/bin

# everything that a change has to pass before it reaches main
check: vet lint test

vet:
	$(GOVET) ./...

test:
	$(GOTEST) -race -count=1 ./...

fmt:
	$(GO) fmt ./...

# --allow-serial-runners: wait for a linter that runs in another folder instead of failing
lint: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) run --allow-serial-runners ./...

$(GOLANGCI_LINT):
	curl -sSfL https://raw.githubusercontent.com/golangci/golangci-lint/$(GOLANGCI_LINT_VERSION)/install.sh | sh -s -- -b $(@D) $(GOLANGCI_LINT_VERSION)

godoc:
	$(BIN_DIR)/godoc -http :6060

deps:
	@go install -v golang.org/x/tools/cmd/godoc@latest
	@go install github.com/mattn/goveralls@latest

cover:
	goveralls

.PHONY: check vet test fmt lint godoc deps cover
