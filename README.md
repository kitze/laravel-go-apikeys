# laravel-go-apikeys

[![Go Reference](https://pkg.go.dev/badge/github.com/kitze/laravel-go-apikeys.svg)](https://pkg.go.dev/github.com/kitze/laravel-go-apikeys)
[![Go](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](https://go.dev)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

SHA-256 hashed API keys, wildcard scope checks, sliding-window rate limiting, and daily UTC usage metering for Laravel for Go.

Built for [Laravel for Go (`go.laravel.com`)](https://go.laravel.com).

## Installation

```bash
go get github.com/kitze/laravel-go-apikeys
```

## Key Features

- Prefix-scoped, SHA-256 hashed API key issuance (`Issue`) where plaintext secrets are shown only once.
- Fine-grained scope authorization with `*` wildcard matching and pluggable persistence `Store`.
- Per-key sliding-window rate limiter (`SlidingWindowLimiter`) and daily UTC usage metering.
- Drop-in Laravel middleware accepting both `Authorization: Bearer` and `x-api-key` headers.

## Quick Start

Register the package in your Laravel for Go `bootstrap/app.go`:

```go
package bootstrap

import (
	"github.com/kitze/laravel-go-apikeys"
	laravel "go.laravel.com"
)

func Options() laravel.Options {
	return laravel.Options{
		Packages: []laravel.Package{
			apikeys.New(),
		},
	}
}

// Retrieve inside any handler:
// keys := apikeys.From(r)
```

## Verification

```bash
go vet ./...
go test -race -count=1 ./...
```

## License

MIT — see [LICENSE](LICENSE).
