default:
    @just --list

# build the respaldo binary
build:
    go build -o respaldo ./cmd/respaldo

# run the tests with the race detector
test:
    go test -race ./... -covermode=atomic -coverprofile=coverage.out

# run golangci-lint
lint:
    golangci-lint run -c .golangci.yml

# check that go.mod and go.sum are tidy
tidy:
    go mod tidy
    git diff --exit-code go.mod go.sum

# update the dependencies
update:
    go get -u ./...
    go mod tidy

# check the release config
release-check:
    goreleaser check

# build a release locally into ./dist without publishing
snapshot:
    goreleaser release --snapshot --clean

# everything CI runs
ci: lint test tidy build release-check
