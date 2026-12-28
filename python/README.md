# keelie-sdk

**The Keelie SDK for Python, by Apiable.** Install it in your own API to sell it: it checks tokens
and scopes inside your process, reports usage, and refuses a caller that has no credits left.

```bash
pip install keelie-sdk
```

You import it as `apiable`. It needs Python 3.9 or later, and works with any ASGI framework, such
as FastAPI or Starlette.

## What it does

- **Checks each token inside your process**, against a key set it fetches and caches. There is no
  call to Apiable on the request path.
- **Applies the scopes of the plan** on each route.
- **Reports usage in batches, after the response.** A failed report never stops a request.
- **Refuses a caller with nothing left to spend** with `402`, at zero credits or at their usage
  limit.
- **Protects an MCP server** as well as a REST API, and serves the metadata that tells an agent
  where to get a token.

## Start

Follow the [quickstart](https://github.com/apiable/keelie-sdk/blob/main/docs/quickstart.md), from
signup to a protected route. The
[reference](https://github.com/apiable/keelie-sdk/blob/main/docs/python.md) has every class, its
arguments and its errors.

## Versions

The API can still change before `1.0`. A change that breaks your code raises the second number, as
in `0.2.0`, so pin `keelie-sdk>=0.1,<0.2`.

Source: <https://github.com/apiable/keelie-sdk>. Apache License 2.0.
