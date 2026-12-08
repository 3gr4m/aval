# Product roadmap

Recorded items, not implemented yet. Order is not priority. Done and removed from here: the iOS app
(WKWebView with the PWA, APNs, Universal Links) and the watch app ([watch.md](watch.md)); API v2 and
MCP, with the removal of the v1 API ([api-v2.md](api-v2.md#removed-in-this-version)).

## 1. Product domain

The domain ties three things: the **passkeys' RP ID**, the app's **Universal Links** and the
**Web Push** origin. Changing it later costs:

- **Passkeys:** the ones enrolled on one domain do not work on another (e.g. `aval.example.com` →
  `aval.example.org`). Each device enrolls again (sign in + new passkey, ~1 min).
- **OIDC:** add the redirect `https://<new>/signin` at the provider.
- **Push:** subscriptions are per origin; the device turns notifications on again on the new domain.
- **App:** the Associated Domains of the iOS and watch apps change with it (new app build).
- **Data:** requests, history and receipts do not change (only `AVAL_PUBLIC_ORIGIN`/`AVAL_RP_ID` and
  the deploy hostname).
- **Transition:** both domains can be served in parallel for a while (two config instances or
  support for several origins/RP IDs), and only then the old one is turned off.

## 2. Interface cleanup (open)

Early use showed an interface that feels "full of mixed things". Candidates: a header with many
actions (↻, Select, History, Settings), the
request summary repeating the card's content, origin metadata competing with the decision. (The
"technical details" block and the risk/urgency chips left with the v1 API.)

## 3. Safety net over the public API (open)

The removed Claude Code hook blocked sensitive commands without an approval. It may come back as a
separate plugin over API v2 (it needs "find an approved request matching this action" and "consume"):
open item 1 of the [proposal](proposals/api-v2.md).
