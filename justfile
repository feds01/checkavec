# checkavec development commands. Run `just` to list them.

set positional-arguments

# List available recipes
default:
    @just --list --unsorted

# Check the tools, and install the pre-commit hooks
setup:
    @command -v go >/dev/null || { echo "go not found, install it with 'brew install go'"; exit 1; }
    @command -v golangci-lint >/dev/null || { echo "golangci-lint not found, install it with 'brew install golangci-lint'"; exit 1; }
    @command -v pre-commit >/dev/null || { echo "pre-commit not found, install it with 'brew install pre-commit' or 'pipx install pre-commit'"; exit 1; }
    pre-commit install

# Run all tests, extra args go to `go test`, e.g. `just test -run Inline`
test *args:
    go test ./... "$@"

# Fuzz one target for a while, e.g. `just fuzz FuzzSanitise 1m`
fuzz target="FuzzSanitise" time="30s":
    go test -run='^$' -fuzz='^{{target}}$' -fuzztime={{time}} .

# Run golangci-lint, formatters included
lint:
    golangci-lint run ./...

# Format all code
fmt:
    golangci-lint fmt ./...

# Tidy go.mod
tidy:
    go mod tidy

# Check the dependencies for known vulnerabilities
vuln:
    go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Sanitise a file with the command, e.g. `just run -report icon.svg`
[no-cd]
run *args:
    go build -o "{{justfile_directory()}}/.bin/checkavec" github.com/feds01/checkavec/cmd/checkavec
    "{{justfile_directory()}}/.bin/checkavec" "$@"

# Run the tests and the linters
ci: test lint

# Serve the package docs as pkg.go.dev shows them
docs:
    go run golang.org/x/pkgsite/cmd/pkgsite@latest -open .
