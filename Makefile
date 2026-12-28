GO ?= go
FUZZTIME ?= 30s

# Tools installed by `go install` live here; adding it to PATH lets the targets
# find them even when it is not on the user's PATH.
GOBIN ?= $(or $(shell $(GO) env GOBIN),$(shell $(GO) env GOPATH)/bin)
export PATH := $(GOBIN):$(PATH)

# Same versions as the CI.
GOLANGCI_LINT_VERSION ?= latest
GOVULNCHECK_VERSION ?= latest
# Used only when shellcheck is not installed.
SHELLCHECK_IMAGE ?= koalaman/shellcheck:v0.12.0

# The files the CI shell job checks.
SH_FILES = $$(git ls-files '*.sh' '.githooks/*')

.PHONY: all init test vet lint vuln shellcheck fuzz tidy hooks work integration e2e test-users remove-test-users

all: vet test

# Once per clone: installs the Go tools and enables the commit-msg hook.
# shellcheck is never installed: a native one is used if present,
# otherwise its Docker image is pulled.
init: hooks
	$(GO) install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
	$(GO) install golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION)
	@command -v shellcheck >/dev/null 2>&1 || docker pull $(SHELLCHECK_IMAGE)

test:
	$(GO) test -race -count=1 ./...

vet:
	$(GO) vet ./...

lint:
	golangci-lint run ./...

vuln:
	govulncheck ./...

# Native shellcheck if available, otherwise the Docker image.
shellcheck:
	@if command -v shellcheck >/dev/null 2>&1; then \
	  shellcheck $(SH_FILES); \
	else \
	  docker run --rm -v "$(CURDIR):/mnt:ro" -w /mnt $(SHELLCHECK_IMAGE) $(SH_FILES); \
	fi

# Runs every fuzz target for FUZZTIME each.
fuzz:
	@for pkg in $$($(GO) list ./...); do \
	  for f in $$($(GO) test -list '^Fuzz' $$pkg | grep '^Fuzz'); do \
	    $(GO) test -run=^$$ -fuzz=^$$f$$ -fuzztime=$(FUZZTIME) $$pkg || exit 1; \
	  done; \
	done

tidy:
	$(GO) mod tidy

# go.work stays local (.gitignore): it builds every Go module here against the
# sibling working copies instead of the versions their go.mod files require.
work:
	@test -f go.work || { $(GO) work init && $(GO) work edit -go=1.27; }
	$(GO) work use $(patsubst %/go.mod,./%,$(wildcard */go.mod))

# Runs whole rounds through the five services against PostgreSQL in Docker
# (README, "Integration tests"). Needs Docker and port 5432 free.
integration: work
	cd integration && $(GO) test -race -count=1 -v ./...

# Tests the running compose stack from outside, the browser included
# (README, "End-to-end tests"). Needs `docker compose up -d --build` first,
# and Chromium.
e2e: work
	cd integration && $(GO) test -race -tags e2e -count=1 -v ./e2e/

# Adds N enrolled test Participants and a test Evaluator to the running stack
# (README, "Test users"), and removes them.
N ?= 12
test-users: work
	cd integration && $(GO) run ./cmd/test-users add $(N)

remove-test-users: work
	cd integration && $(GO) run ./cmd/test-users remove

# Enables the commit-msg hook in .githooks here and in every submodule.
hooks:
	git config core.hooksPath .githooks
	git submodule foreach --quiet 'git config core.hooksPath .githooks'
