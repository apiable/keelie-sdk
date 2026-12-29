# Quickstart

This page takes you from nothing to a protected route in your own API. You sign up, install the
SDK, configure it, and protect one route. At the end, a call with no token gets `401`, and a call
with a Consumer's token gets your answer.

You need Python 3.9 or later, an API on FastAPI or another ASGI framework, `curl` and `jq`.
On Node and Express, do steps 1 and 2 here, then follow the [Node reference](node.md#get-started-with-express).
On .NET and ASP.NET Core, do steps 1 and 2 here, then follow the [.NET reference](dotnet.md#get-started-with-aspnet-core).

The SDK needs https for your API and for the issuer. Test it against a hosted keelie, not a local
stack, which serves plain http.

> **Go:** steps 1, 2, 6 and 7 are the same. For steps 3 to 5 with `net/http`, follow the
> [Go reference](go.md#get-started-with-nethttp).

> **Ruby:** on Rails or another Rack app, follow steps 1 and 2 here, then the
> [Ruby reference](ruby.md#get-started-with-rails) from step 3.

## 1. Sign up

Set the address of keelie and of its token endpoint once. The examples below read them.
keelie is in beta, at `api.dev.keelie.io`. This address changes when production opens.

```bash
KEELIE=https://api.dev.keelie.io
TOKEN_URL=$KEELIE/realms/keelie/protocol/openid-connect/token
```

Sign up. `slug` is a short name for your company: lowercase letters, digits and hyphens.

```bash
curl -s -X POST $KEELIE/orgs \
  -H 'Content-Type: application/json' \
  -d '{"slug": "portal-labs", "name": "Portal Labs"}' > signup.json
jq '{id, issuer}' signup.json
```

The answer holds your org and two credentials.

| Member | What it is | Where it goes |
|---|---|---|
| `id` | Your org id. Every token of your Consumers carries it as `org_id`. | The SDK configuration |
| `issuer` | The issuer of your Consumers' tokens: your own realm, on your own host, `https://{slug}.dev.keelie.io/realms/{id}`. Copy it as it is. | The SDK configuration |
| `credential` | Your admin credential. It manages keelie. | Your password manager. **Never put it in your application.** |
| `sdk_credential` | The credential of the SDK. It can report usage and read your products, and nothing else. | Your application's secrets |

> **Caution:** keelie shows each client secret in this answer only. It cannot show a secret again.
> Store both secrets now, then delete `signup.json`.

## 2. Register your API, with its address

keelie writes the address of your API into the `aud` claim of every token of a Consumer of this
product. The SDK refuses a token that names another address. Use the exact address that a client
calls, path included, with no final slash. Each product has its own address.

```bash
ADMIN_ID=$(jq -r .credential.client_id signup.json)
ADMIN_SECRET=$(jq -r .credential.client_secret signup.json)
ORG_ID=$(jq -r .id signup.json)
ADMIN_TOKEN=$(curl -s -u "$ADMIN_ID:$ADMIN_SECRET" -d grant_type=client_credentials \
  $TOKEN_URL | jq -r .access_token)

curl -s -X POST $KEELIE/products \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"type": "api", "url": "https://api.portal-labs.example/v1/openapi.json", "resource": "https://api.portal-labs.example/v1"}' \
  | jq '{id, resource}'
```

keelie publishes no plan of the product, and issues no Consumer credential on it, before you set
this address. You can set it later with `PATCH /products/{productId}`.

## 3. Install the SDK

```bash
pip install keelie-sdk
```

> **Note:** use version 0.1.0 or later. Earlier versions do not have the stop that step 5 uses.

## 4. Configure the SDK

Give your application these values from step 1 and step 2. Read them from the environment, never
from source code.

| Variable | Value |
|---|---|
| `KEELIE_URL` | The address of keelie |
| `KEELIE_TOKEN_URL` | `$TOKEN_URL` from step 1 |
| `KEELIE_ISSUER` | `issuer` from the signup answer |
| `KEELIE_ORG_ID` | `id` from the signup answer |
| `KEELIE_RESOURCE` | The address of this product from step 2. Each server uses the address of its own product. |
| `KEELIE_SDK_CLIENT_ID`, `KEELIE_SDK_CLIENT_SECRET` | `sdk_credential` from the signup answer |

The SDK takes an `httpx.AsyncClient` to talk to keelie. The SDK holds no secret of its own, so the
client carries your SDK credential. This class mints a token with it, keeps the token until it
expires, and mints again on a `401`. Copy it as it is.

```python
# keelie_auth.py
import time
import uuid

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import load_pem_private_key


class SdkCredential(httpx.Auth):
    """Sends a token of the SDK credential with each request to keelie."""

    requires_response_body = True

    def __init__(self, token_url: str, client_id: str, client_secret: str) -> None:
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._signer = None
        self._token = ""
        self._expires_at = 0.0

    @classmethod
    def from_private_key(
        cls, token_url: str, client_id: str, key_file: str, audience: str, kid: str = "k1"
    ) -> "SdkCredential":
        """Signs in with a key pair, with no secret. audience is the issuer of token_url."""
        with open(key_file, "rb") as file:
            key = load_pem_private_key(file.read(), password=None)
        if isinstance(key, ec.EllipticCurvePrivateKey) and isinstance(key.curve, ec.SECP256R1):
            algorithm = "ES256"
        elif isinstance(key, rsa.RSAPrivateKey) and key.key_size >= 2048:
            algorithm = "RS256"
        else:
            raise ValueError("the key must be EC P-256, or RSA of 2048 bits or more")
        credential = cls(token_url, client_id, "")
        credential._signer = (key, algorithm, kid, audience)
        return credential

    def _form(self) -> dict:
        form = {"grant_type": "client_credentials", "client_id": self._client_id}
        if self._signer is None:
            form["client_secret"] = self._client_secret
            return form
        key, algorithm, kid, audience = self._signer
        now = int(time.time())
        claims = {
            "iss": self._client_id,
            "sub": self._client_id,
            "aud": audience,
            "jti": str(uuid.uuid4()),  # new for each mint: the issuer refuses a replay
            "iat": now,
            "exp": now + 60,
        }
        form["client_assertion_type"] = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
        form["client_assertion"] = jwt.encode(claims, key, algorithm, headers={"kid": kid})
        return form

    def auth_flow(self, request):
        if time.monotonic() >= self._expires_at:
            yield from self._mint()
        request.headers["Authorization"] = f"Bearer {self._token}"
        response = yield request
        if response.status_code == 401:
            yield from self._mint()
            request.headers["Authorization"] = f"Bearer {self._token}"
            yield request

    def _mint(self):
        response = yield httpx.Request("POST", self._token_url, data=self._form())
        response.raise_for_status()
        body = response.json()
        self._token = body["access_token"]
        # Mint again before the token expires.
        lifetime = body["expires_in"]
        self._expires_at = time.monotonic() + max(lifetime - 30, lifetime / 2)
```

### Sign in with a key pair instead of a secret

With a key pair, your application holds no secret of keelie. keelie keeps the public key only.
Make an EC P-256 key, and give keelie its public key set:

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out keelie-sdk.pem
chmod 600 keelie-sdk.pem
python -c 'import json; from jwt.algorithms import ECAlgorithm as A
from cryptography.hazmat.primitives.serialization import load_pem_private_key as load
key = load(open("keelie-sdk.pem", "rb").read(), None).public_key()
print(json.dumps({"jwks": {"keys": [{**json.loads(A.to_jwk(key)), "kid": "k1", "alg": "ES256", "use": "sig"}]}}))' > jwks.json

curl -s -X POST $KEELIE/orgs/$ORG_ID/credentials \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Idempotency-Key: $(python -c 'import uuid; print(uuid.uuid4())')" \
  -H 'Content-Type: application/json' \
  -d @jwks.json | jq '{id, client_id, auth_type}'

curl -s $KEELIE/realms/keelie/.well-known/openid-configuration | jq -r .issuer
```

The answer has `"auth_type": "private_key_jwt"` and no secret. Put its `client_id` in
`KEELIE_SDK_CLIENT_ID`, the path of `keelie-sdk.pem` in `KEELIE_SDK_KEY_FILE`, and the `issuer`
from the last command in `KEELIE_SDK_AUDIENCE`. Then make the `SdkCredential` in step 5 like this:

```python
auth=SdkCredential.from_private_key(
    env["KEELIE_TOKEN_URL"],
    env["KEELIE_SDK_CLIENT_ID"],
    env["KEELIE_SDK_KEY_FILE"],
    env["KEELIE_SDK_AUDIENCE"],
),
```

For each mint, it signs a new assertion that is valid for 60 seconds. An RSA key of 2048 bits or
more works too. When it works, revoke the SDK credential from the signup answer, which has a
secret: `GET /orgs/{orgId}/credentials` lists it, and `POST /credentials/{credentialId}:revoke`
revokes it. To change the key, issue a new credential with the new key, deploy it, then revoke the
old one.

## 5. Protect a route

```python
# main.py
import os
from contextlib import asynccontextmanager

import httpx
from fastapi import FastAPI, Request

from fastapi.responses import Response

from apiable import (
    InsufficientScope,
    ProtectedResourceMetadata,
    ScopeMap,
    TokenGuard,
    TokenVerifier,
    UsageReporter,
)
from keelie_auth import SdkCredential

env = os.environ
keelie = httpx.AsyncClient(
    base_url=env["KEELIE_URL"],
    auth=SdkCredential(
        env["KEELIE_TOKEN_URL"], env["KEELIE_SDK_CLIENT_ID"], env["KEELIE_SDK_CLIENT_SECRET"]
    ),
    timeout=10,
)
verifier = TokenVerifier(env["KEELIE_ISSUER"], env["KEELIE_RESOURCE"], env["KEELIE_ORG_ID"])
metadata = ProtectedResourceMetadata(env["KEELIE_RESOURCE"], env["KEELIE_ISSUER"])
scopes = ScopeMap({("GET", "/v1/orders/{order_id}"): "orders:read"})
reporter = UsageReporter(keelie)


@asynccontextmanager
async def lifespan(app: FastAPI):
    await reporter.start()
    yield
    await reporter.aclose()
    await keelie.aclose()


app = FastAPI(lifespan=lifespan)
app.add_middleware(TokenGuard, verifier=verifier, metadata=metadata, reporter=reporter)


@app.exception_handler(InsufficientScope)
async def insufficient_scope(request: Request, exc: InsufficientScope) -> Response:
    challenge = metadata.challenge("insufficient_scope")
    return Response(status_code=403, headers={"WWW-Authenticate": challenge})


@app.get("/v1/orders/{order_id}")
async def read_order(order_id: str, request: Request) -> dict[str, str]:
    claims = request.state.apiable_claims
    scopes.check(claims, "GET", "/v1/orders/{order_id}")  # raises InsufficientScope
    reporter.record(
        claims.azp, "GET /v1/orders/{order_id}", credits=1, consumer_id=claims.consumer_id
    )
    return {"order_id": order_id}
```

What each line does:

- `TokenGuard` checks the token of every request under your address. It refuses a missing or bad
  token with `401`, before your route runs. With `reporter`, it also refuses a Consumer who has no
  credits left, or who reached their usage limit, with `402`. See
  [the stop](python.md#stop-a-caller-that-has-nothing-left-to-spend).
- `scopes.check` refuses a token that does not carry the scope of the route. The exception handler
  answers `InsufficientScope` with `403`.
- `reporter.record` puts one usage event in memory and returns at once. A background task sends
  the events to keelie every 5 seconds. `credits` is what the call costs the Consumer.
  `consumer_id` names the Consumer on a token for a person, whose `azp` is an agent's client. On a
  credential's token it is `None`.

For the Consumer website, clone [keelie-starter](https://github.com/apiable/keelie-starter). For a
complete protected API, see its [`example-api/`](https://github.com/apiable/keelie-starter/tree/main/example-api).

## 6. Check it

Start your API, then call it with no token.

```bash
curl -si https://api.portal-labs.example/v1/orders/42 | head -n 3
```

The answer is `401`, with `WWW-Authenticate: Bearer resource_metadata="..."`. An agent follows that
address to find your issuer.

## 7. Make a call with a Consumer's token

A Consumer needs a credential of their own first. Make it with `$ADMIN_TOKEN`, in this order. The
[keelie API](#the-keelie-contract) gives the body of each call.

1. `POST /products`: your API. You made it in step 2.
2. `POST /products/{productId}/plans`: a plan that grants the scope `orders:read`. Then
   `POST /plans/{planId}:publish`. A free plan needs no payment setup.
3. `POST /subjects`: the Consumer.
4. `POST /subscriptions`: the Consumer on that plan.
5. `POST /credentials` with the `subscription_id`. Store the answer's `client_id` as `CONSUMER_ID`
   and its `client_secret` as `CONSUMER_SECRET`. keelie shows the secret once.

The Consumer mints a token at your issuer and calls your API.

```bash
CONSUMER_TOKEN=$(curl -s -u "$CONSUMER_ID:$CONSUMER_SECRET" \
  -d grant_type=client_credentials \
  -d resource=https://api.portal-labs.example/v1 \
  "$(jq -r .issuer signup.json)/protocol/openid-connect/token" | jq -r .access_token)

curl -s https://api.portal-labs.example/v1/orders/42 \
  -H "Authorization: Bearer $CONSUMER_TOKEN"
```

The answer is `{"order_id": "42"}`. Within 5 seconds, the SDK reports the call to keelie.

## Report an outcome from a background job

With a price on an outcome, the work can finish after the request that started it. Keep the
Consumer's `claims.azp` and `claims.consumer_id` with the job, and report the outcome from the
job. Your SDK credential sends the report. `outcome_id` makes keelie charge the outcome once, also when the job reports it
again ([Charge an outcome once](python.md#charge-an-outcome-once)).

In an async worker, make one reporter for the worker. Call `start()` when the worker starts and
`aclose()` when it stops, as in the lifespan above.

```python
async def finish_video(job: Job) -> None:
    ...  # the work
    reporter.record(
        job.azp,
        "POST /videos",
        unit="outcome",
        credits=50,
        outcome_id=str(job.id),
        consumer_id=job.consumer_id,
    )
```

A sync worker, such as a Celery task, has no event loop. `record()` alone does not send the event
there. Run the reporter in `asyncio.run` around the job:

```python
import asyncio
import os

import httpx
from apiable import UsageReporter
from keelie_auth import SdkCredential

env = os.environ


def finish_video(job: Job) -> None:
    ...  # the work
    asyncio.run(report_outcome(job))


async def report_outcome(job: Job) -> None:
    async with httpx.AsyncClient(
        base_url=env["KEELIE_URL"],
        auth=SdkCredential(
            env["KEELIE_TOKEN_URL"], env["KEELIE_SDK_CLIENT_ID"], env["KEELIE_SDK_CLIENT_SECRET"]
        ),
        timeout=10,
    ) as keelie:
        reporter = UsageReporter(keelie)
        await reporter.start()
        reporter.record(
            job.azp,
            "POST /videos",
            unit="outcome",
            credits=50,
            outcome_id=str(job.id),
            consumer_id=job.consumer_id,
        )
        await reporter.aclose()
```

`aclose()` sends the event before the job ends. If keelie does not answer in 10 seconds, or
refuses the batch, the event is lost, with a log line. `aclose()` does not raise, so the job does
not know. Report the outcome again from the next status request of the Consumer, or on a schedule,
with the same `outcome_id`: keelie burns it once.

## Next

- [Python SDK reference](python.md): every class, its arguments, its return value and its errors.
- [Node SDK reference](node.md): the same for Node and Express.
- [Go SDK reference](go.md): the Go module and its `net/http` middleware.
- [Ruby SDK reference](ruby.md): the Ruby gem, for Rack and Rails.
- [.NET SDK reference](dotnet.md): the same for .NET and ASP.NET Core.
- [When keelie is down](when-keelie-is-down.md): what the SDK does in each failure.

## The keelie contract

The SDK follows two public documents. Use them if you check tokens with your own JWT library or
gateway, or if you report usage from another language.

- The keelie API, as OpenAPI:
  <https://raw.githubusercontent.com/apiable/keelie-sdk/contract/openapi/keelie.json>. It is
  published with each keelie release.
- The token rules: the claims, the order of the checks and the key set:
  <https://github.com/apiable/keelie-sdk/blob/contract/docs/token-rules.md>. They are published
  with the API.
