# keelie webhooks

This page is for a Provider who receives events from keelie. keelie sends each event as an HTTP
`POST` to an endpoint that you register. Each message is signed. The signature follows the
[Standard Webhooks](https://www.standardwebhooks.com/) specification.

A webhook is a notification. It is not an invoice, and it moves no money.

## Register an endpoint

There are two ways. They differ only in how you check the messages:

| | You check with | Use it when |
|---|---|---|
| `POST /webhook-endpoints:register` | keelie's public key, which is not a secret | An agent sets it up, or you want no secret to keep |
| `POST /webhook-endpoints` | A secret, shown once | Your webhook library checks a secret only |

- Send `url` and `event_types`. Your credential needs the scope `webhooks:write`.
- Your agent can do it with the tool `registerWebhookEndpoint` of keelie's MCP server.
- The URL uses `https` on port 443 and has a host name. It has no user and no fragment. The
  address must be on the public internet.
- Both answers hold `id` and `public_key`, which starts with `whpk_`. Your code needs both for the
  check. You can read them again at any time.
- The answer of `POST /webhook-endpoints` also holds `secret`, which starts with `whsec_`. **keelie
  shows the secret once.** Store it now. keelie cannot show it again.
- Put your route live before you register it. keelie disables an endpoint that fails every try. Your
  route can check a message only when it has the `id` and `public_key`, so deploy it once more with
  those. Until then, refuse every message.
- You can register at most 10 endpoints.
- `GET /webhook-endpoints` lists your endpoints. `PATCH` and `DELETE` on
  `/webhook-endpoints/{webhookEndpointId}` change or remove one. Reads need `webhooks:read`.
- To get a new secret, delete the endpoint and register it again.

## The events

| Event | When keelie sends it |
|---|---|
| `usage.threshold` | A Consumer is close to a limit, or reached it. See [Warn a Consumer before their calls stop](#warn-a-consumer-before-their-calls-stop). |
| `usage.reports_stopped` | Consumers still fetch tokens for one of your products, and your API reports no more use. See [Your API stopped reporting use](#your-api-stopped-reporting-use). |
| `allowance.threshold` | You used 80 or 100 percent of your own allowance for new credentials this month. See [Your own allowance](#your-own-allowance). |
| `subscription.created` | You subscribed a Consumer to a plan. |
| `subscription.updated` | A subscription changed: its plan, its spend cap, or its `status`, for example to `past_due`, `suspended` or `canceled`. Also when the state of its automatic top-up changes. |
| `subscription.plan_change_announced` | You announced a new price to a Consumer. See [Tell a Consumer about a new price](#tell-a-consumer-about-a-new-price). |
| `credential.revoked` | A credential was revoked. It mints no new token. |

Each body is JSON with three members:

```json
{
  "type": "credential.revoked",
  "timestamp": "2026-10-20T09:41:00.123456Z",
  "data": {
    "id": "01a01e21-6f52-71ff-b46c-fd247e435c0e",
    "client_id": "01a0c35ea80371e6af8c18efc3c768f4",
    "subscription_id": "01a01e21-6f52-71ff-b46c-fd229f3f6b29",
    "revoked_at": "2026-10-20T09:41:00.123456Z"
  }
}
```

- `data` holds ids and the change. It never holds a secret.
- Credits are decimal strings, such as `"10.5"`.
- Read the current state with the API when you need more than the ids.

The `data` of each event:

- `usage.threshold`: `subscription_id`, `spent`, `limit`, `limit_applied` (`credits`, `spend_cap`
  or `cost_ceiling`) and `percent`.
- `usage.reports_stopped`: `product_id`, `last_reported_at` and `last_token_at`.
- `allowance.threshold`: `used`, `total`, `percent` and `resets_at`.
- `subscription.created` and `subscription.updated`: `id`, `subject_id`, `plan_id`, `status`,
  `spend_cap` (`null` when there is none), `spend_alert_percent`, `auto_reload` (`threshold`,
  `pack` and `monthly_limit`, or `null` when it is off) and `auto_reload_state`. When
  `auto_reload_state` is `failed` or `action_required`, the bank refused a charge, and keelie
  charges nothing more. Ask the Consumer to top up and save a card, or send their new consent in
  `auto_reload`.
- `subscription.plan_change_announced`: `subscription_id`, `subject_id`, `external_ref` (your own
  id for the Consumer), `month`, `acceptance_required`, `currency`, and the two plans as `current`
  and `new`. Each has `plan_id`, `name`, `fee`, `credits_per_period` and `credit_packs`. Prices are
  in minor units.
- `credential.revoked`: `id`, `client_id`, `subscription_id` and `revoked_at`.

## Your own allowance

Your Keelie plan gives a number of credits each month. Each Consumer credential uses one at its first
token of the month. keelie sends `allowance.threshold` when 80 percent is used, and again at 100.

- At `percent` 100, a **new** credential gets no token until `resets_at`. A credential that already
  has a token this month keeps getting them.
- Move to a larger plan, or add more to your month, and new credentials work at once. When the larger
  number is 80 or 100 percent used, keelie sends the event again.
- `GET /orgs/{orgId}` shows the same numbers at any time: `allowance_used`, `allowance_total` and
  `allowance_resets_at`.

## Your API stopped reporting use

The SDK in your API reports each call to keelie. When it can't, your API goes on answering, and the
calls are free. keelie sends `usage.reports_stopped` when Consumers who had used a product still
fetch tokens for it, and no use of it arrived for about an hour.

- The usual cause is the SDK's credential: it was revoked, or it is missing after a deploy. Look in
  your API's log for the SDK's errors. Another cause is a deploy without the SDK.
- keelie sends it once. When use is reported again and later stops, keelie sends it again.
- It is a sign and not proof. It also comes when Consumers fetch tokens and make no call.
- It does not come for a product that never reported use, or that nobody fetches tokens for.

## Warn a Consumer before their calls stop

A Consumer's calls stop when their credits are used up, or when their spend this month reaches its
limit. keelie sends `usage.threshold` twice for each limit: at the subscription's
`spend_alert_percent` (80 unless you change it), and at 100. keelie sends no email to your
Consumers. Pass the warning on to them.

| `limit_applied` | `limit` | `spent` |
|---|---|---|
| `credits` | The balance after the last grant or top-up | The credits used since then |
| `spend_cap`, `cost_ceiling` | The Consumer's limit, or the one of the plan | The credits used in this UTC month |

- At `percent` 100, the calls stop. Send the Consumer to the page where they buy credits or raise
  their limit.
- A usage report that passes both levels at once sends one event, with `percent` 100.
- While the automatic top-up works, there is no first warning for the credits: keelie buys the next
  pack. A Consumer who still reaches zero gets the event with `percent` 100.
- After a top-up or in a new month, the warnings start again.

## Tell a Consumer about a new price

When you call `:announce-plan-change`, or `:move-consumers` for everyone on a plan, keelie sends `subscription.plan_change_announced`. keelie sends
no email to your Consumers and holds no address of them. Write to them the same day, because their 30
days have started. Tell them:

- The old price and the new one: the fee, the credits and the packs, from `current` and `new`.
- The first day of the new price: the 1st of `month`, in UTC.
- What happens if they do nothing. With `acceptance_required`, the subscription ends that day and
  they pay nothing more. Without it, they pay the new price.
- How to accept and how to leave: a link to their account page.

If you call the change off, keelie sends no event. Tell them yourself.

## Check the signature

Each message carries three headers:

| Header | Value |
|---|---|
| `webhook-id` | The message id, for example `msg_01a01e216f5271ffb46cfd3b7d1e8c42`. It is the same on every try. |
| `webhook-timestamp` | The time of this try, in seconds since 1970-01-01 UTC. |
| `webhook-signature` | Two signatures, separated by a space: `v1,` and `v2a,`, each followed by base64. |

Check one of the two. `v2a` needs the public key, and `v1` needs the secret. Refuse a message that
fails the check, because anyone can send a request to your URL.

### With the public key

Use a Standard Webhooks library, version 1.4.2 or later. In Python, install
`standardwebhooks[asymmetric]`:

```python
from standardwebhooks.webhooks import WebhookAsymmetric

webhook = WebhookAsymmetric(endpoint_id, [public_key])
payload = webhook.verify(raw_body, headers)
```

In JavaScript, install `standardwebhooks`:

```javascript
import { WebhookAsymmetric } from "standardwebhooks";

const webhook = new WebhookAsymmetric(endpointId, [publicKey]);
const payload = webhook.verify(rawBody, headers);
```

- `endpoint_id` is the `id` of your endpoint, and `public_key` is its `public_key`. Keep them in your
  settings. Never take either of them from the message.
- `raw_body` is the body as it arrived. Do not parse it before the check.
- The library refuses a message whose timestamp is more than 5 minutes from your clock.

Without a library, do these steps:

1. Read the body as raw bytes. Do not parse it and serialize it again before the check.
2. Remove `whpk_` from the public key. Decode the rest with standard base64. The result is an
   ed25519 public key of 32 bytes.
3. Make the signed content: `{endpoint id}.{webhook-id}.{webhook-timestamp}.{body}`.
4. Compute the SHA-256 of the signed content. Use the 32 raw bytes, not hex.
5. Decode the `v2a,` signature in the header with standard base64. Check it as an ed25519 signature
   of those 32 bytes. Accept the message if it is valid.
6. Refuse a message whose timestamp is more than 5 minutes from your clock.

### With the secret

Do these steps for each message:

1. Read the body as raw bytes. Do not parse it and serialize it again before the check.
2. Remove `whsec_` from your secret. Decode the rest with standard base64. The result is the key.
3. Make the signed content: `{webhook-id}.{webhook-timestamp}.{body}`.
4. Compute HMAC-SHA256 of the signed content with the key. Encode the result with standard
   base64.
5. Compare your value with each `v1,` signature in the header. Use a constant-time compare.
   Accept the message if one of them is equal.
6. Refuse a message whose timestamp is more than 5 minutes from your clock.

You can use a Standard Webhooks library instead of these steps. It does the same check. Any version
works:

```python
from standardwebhooks.webhooks import Webhook

payload = Webhook(secret).verify(raw_body, headers)
```

Libraries for other languages are at
[github.com/standard-webhooks/standard-webhooks](https://github.com/standard-webhooks/standard-webhooks/tree/main/libraries).

## Answer, and the retries

- Answer with a `2xx` status code within 15 seconds. keelie does not read your answer's body.
- Any other answer, a time-out or a connection error is a failure. A `3xx` is a failure too:
  keelie follows no redirect. Change the URL instead.
- keelie tries a failed message again after 5 seconds, 5 minutes, 30 minutes, 2 hours, 5 hours,
  10 hours, 14 hours, 20 hours and 24 hours. That is 10 tries in about 75 hours. Each wait can
  move by up to 10 percent.
- When you answer with `Retry-After`, keelie waits at least that long, up to 24 hours.
- A message can arrive more than once. Use `webhook-id` to find a repeat.
- Messages can arrive out of order. Use `timestamp` in the body to order them.

## A disabled endpoint

keelie disables an endpoint in two cases:

- A message failed all 10 tries. `disabled_reason` is `retries_exhausted`.
- The endpoint answered `410 Gone`. `disabled_reason` is `gone`.

A disabled endpoint receives nothing. keelie does not keep the events that happen while it is
disabled.

- `GET /webhook-endpoints/{webhookEndpointId}` shows `status` and `disabled_reason`.
- `GET /webhook-endpoints/{webhookEndpointId}/deliveries` shows each message, how many tries
  keelie made, the next try, the last status code and the reason the last try failed.
- To turn the endpoint on again, send `PATCH` with `{"status": "active"}`.
