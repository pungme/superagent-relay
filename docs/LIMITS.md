# Relay limits — what Cloudflare bills and how the relay stays inside it

Cloudflare Workers Free (docs read 2026-12-13): per day 100,000 Durable Object requests, 100,000 Worker requests,
100,000 SQLite rows written, 13,000 GB-s duration; 5 GB storage in total. Relayed bytes are NOT billed.
Over any daily limit, Durable Object operations may fail for everyone until 00:00 UTC.
Incoming WebSocket messages are billed 20 messages = 1 request (documented for paid plans; not confirmed for Free —
set `RELAY_MESSAGES_PER_REQUEST=1` to count every message as a request). Outgoing messages are free.

## Per machine, per UTC day (src/core.ts LIMITS)
| | Free | Plus |
|---|---|---|
| Requests (main cap) = incoming messages / 20 + 2 per connection | 2,000 | 20,000 |
| Data (secondary guard) | 500 MB | 5 GB |
| Rate | 100 messages/s, 2 MB/s | same |

The apps show one number, in MB ("X MB of Y MB today"): whichever of the two budgets is further along, put on the MB
scale (`usage.bytes` / `usage.limit`). Raw numbers ride along in the same frame (`dataBytes`, `requests`, `requestLimit`).

A machine that is shut out for the day is marked (`locked` in its saved counters: `budget` or `relay-full`), so its phone
hears "limit reached" (`{"t":"offline","reason":"quota"}`, 4413) and not "offline", also after the relay restarts. The
mark goes when the Mac is let in again, a plan is bought, the count is cleared, or the day turns. The Node host
(`src/node.ts`) saves nothing: a restart there starts the day over.

## Whole relay, per UTC day
`RelayBudget` Durable Object counts billed requests from every room (batched per 100). At 80% of
`RELAY_DAILY_REQUEST_BUDGET` (default 100,000) FREE machines are closed and refused until 00:00 UTC; Plus machines keep
the last 20%. The worker reads that state through a one-minute cache, so checking costs no request on most connects.

The Mac's keepalive (`{"t":"ping"}`) is answered by Cloudflare's WebSocket auto-response without waking the object, so an
idle Mac costs nothing (it was ~3,500 messages a day).

## Storage
The relay stores no messages, images or files (it is blind). Per machine: today's counters and the Plus grant, well
under 1 KB. Per active address: the gate's list, ~2 KB, deleted a day after the address was last seen. One counter row
for the whole relay. 5 GB covers millions of machines; no per-machine storage cap is needed.

## In people (estimates)
- Phone open in the foreground pings every 25 s: ~3,500 messages ≈ 175 requests if it stays open all day.
- A typical day (phone open 1–2 h, a few chats, ~20 connections): ~300 requests.
- 80,000 requests for free machines ≈ **~270 typical people a day** at 20:1; if Free bills every message (1:1),
  **~15** — check the Cloudflare dashboard's Durable Object requests after a day and set `RELAY_MESSAGES_PER_REQUEST`.
- At the per-machine cap (2,000), 40 free machines alone fill the free share.
- Workers Paid ($5/month) includes 1 million DO requests and 10 million Worker requests a month; raise
  `RELAY_DAILY_REQUEST_BUDGET` to match.
