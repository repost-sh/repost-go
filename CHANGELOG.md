# Changelog

## 0.4.0

- Requires Go 1.26. `golang.org/x/net` moves to 0.60.0 for GO-2026-6617, GO-2026-6613 and GO-2026-6612.
- The `otel` module requires OpenTelemetry Go 1.47.0, for GO-2026-6974 in `go.opentelemetry.io/otel/trace`.
- An HTTP 409 whose JSON body carries a message id is an accepted idempotent replay: `Send` returns a `SendResult` with the original message's id instead of an error. Its timestamp is the original message's when the body carries a valid RFC 3339 one, otherwise the sent envelope's. A 409 whose body is over the response limits fails with `RESPONSE_TOO_LARGE` and `POSSIBLY_SENT` and is not retried, as a 2xx would. Any other 409 is handled as before.
- Publish request bodies are capped at 256 KiB, the server's 413 threshold. A larger body fails before sending with `REQUEST_TOO_LARGE` and `NOT_SENT`. The cap was 1 MiB; the 1 MiB response cap is unchanged.
- A host with several addresses is dialed Happy Eyeballs style (RFC 8305): address families interleaved, the next address tried when one fails or after 250 ms. When every address fails, the error is the most telling one (a reset from a server that was reached, then a timeout, then a refusal) instead of whichever failed last, so a `localhost` endpoint whose `::1` refuses and whose `127.0.0.1` resets reports `IO`/`CONNECTION_RESET`, not `CONNECT`/`CONNECT_REFUSED`. The default resolver takes this path too.

## 0.3.0

- Certified all 415 transport-contract cases through native Go tests: 329 runtime/custom-transport cases, 14 concurrency scenarios, 49 production HTTP cases, and 23 enterprise network cases.
- The raw HTTP/1.1 and HTTP/2 transport becomes the default, with explicit proxy, TLS, mTLS, DNS, and connection-pool options.
- Client configuration and environment fallbacks are snapshotted at construction.
- `Transport` performs one attempt; the runtime owns retries, deadlines, and classification.
- `Error` is the operation failure type.
- Generated clients own a runtime and must be closed.
- Stable error codes, categories, delivery states, diagnostics, observers, and OpenTelemetry bridges.
- Bounded concurrency and byte admission.
- Deterministic test controls in `reposttest`.
