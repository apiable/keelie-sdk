# Keelie SDK

**Keelie by Apiable.** You, the Provider, install this library in your own API to sell it. It checks
tokens and scopes inside your own process, and it reports usage.

> **Status: six SDKs are released. Their APIs can still change before `1.0`.**
>
> - Python, for any ASGI framework, such as FastAPI: `pip install keelie-sdk`
> - Node, for Express: `npm install keelie`
> - Go, with `net/http` middleware: `go get github.com/apiable/keelie-sdk/go`
> - Ruby, for any Rack app, with a scope check for Rails: `bundle add keelie`
> - .NET, for ASP.NET Core: `dotnet add package Keelie.AspNetCore`
> - PHP, with PSR-15 middleware: `composer require apiable/keelie-sdk`
>
> Everything that ships is published here, under the Apache License 2.0, so that you can read what
> runs in your process instead of taking our word for it.

## Documentation

| Page | What it holds |
|---|---|
| [Quickstart](docs/quickstart.md) | From signup to a protected route, on one page. |
| [Python SDK reference](docs/python.md) | Every class, its arguments, its return value and its errors. |
| [Node SDK reference](docs/node.md) | The same for Node and Express, and where Node differs from Python. |
| [Go SDK reference](docs/go.md) | Every type and function of the Go module, and where Go differs from Python. |
| [Ruby SDK reference](docs/ruby.md) | The Ruby gem, for Rack and Rails, and where it differs from Python. |
| [.NET SDK reference](docs/dotnet.md) | The same for .NET and ASP.NET Core, and where .NET differs from Python. |
| [PHP SDK reference](docs/php.md) | The PHP package, for PSR-15 frameworks, and where PHP differs from Python. |
| [When keelie is down](docs/when-keelie-is-down.md) | What the SDK does in each failure. |

**You can use keelie without this SDK.** The token is a standard JWT, and the usage API is plain
HTTP. Check tokens with the JWT library or the gateway you already have, and report usage from any
language. Both follow the published keelie contract:
<https://raw.githubusercontent.com/apiable/keelie-sdk/contract/openapi/keelie.json> and the
[token rules](https://github.com/apiable/keelie-sdk/blob/contract/docs/token-rules.md), published
with each keelie release.

## What it does

- **Check each token inside your process.** The SDK verifies a token against the issuer's key set,
  which it fetches and caches. It never asks Apiable for a verdict on a request.
- **Apply the scopes of the plan** on each route of your API.
- **Report usage in batches, after the response.** A failed report never stops a request. A failed
  token check does, and that check is local.

## What it never does

- **It is not in the path of your API call.** Your requests do not pass through Apiable. Nothing
  in this SDK forwards, proxies or terminates them.
- **What Apiable charges you never comes from what this SDK reports.** It comes only from what
  Apiable sees at its own endpoints. The usage this SDK reports feeds your dashboards and your
  spend caps.

## Layout

| Folder | What it holds |
|---|---|
| [`python/`](python/) | The Python package `keelie-sdk`, imported as `apiable`. Released on [PyPI](https://pypi.org/project/keelie-sdk/). |
| [`node/`](node/) | The Node package `keelie`, with adapters for Express. Released on [npm](https://www.npmjs.com/package/keelie). |
| [`go/`](go/) | The Go module `github.com/apiable/keelie-sdk/go`. Released, with tags of the form `go/v0.1.0`. |
| [`ruby/`](ruby/) | The Ruby gem `keelie`. Released on [RubyGems](https://rubygems.org/gems/keelie). |
| [`dotnet/`](dotnet/) | The .NET packages `Keelie` and `Keelie.AspNetCore`. Released on [NuGet](https://www.nuget.org/packages/Keelie.AspNetCore). |
| [`php/`](php/) | The PHP package `apiable/keelie-sdk`, with PSR-15 middleware. Released on [Packagist](https://packagist.org/packages/apiable/keelie-sdk), from the read-only copy [`keelie-sdk-php`](https://github.com/apiable/keelie-sdk-php). |
| [`docs/`](docs/) | The documentation. |

## Security

Report a vulnerability privately. See [SECURITY.md](SECURITY.md).

## Contributing

Contributions are welcome under the Developer Certificate of Origin. See
[CONTRIBUTING.md](CONTRIBUTING.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Copyright 2026 Apiable Oy.
