# repost-go

Type-safe webhook publishing for Go, generated from your Repost schema. The runtime handles descriptor-driven serialization, Standard Webhooks envelopes, idempotency, retries, and publishing — you call typed methods on a generated client:

```go
import repost "github.com/repost-sh/repost-go"
```

It is part of the [Repost](https://repost.sh) platform for versioned, schema-first webhooks. Generated clients embed the types from your schema; this package implements every behavior behind them. See the [documentation](https://repost.sh/docs) for the full picture.

## Getting started

- [Quickstart](https://repost.sh/docs/send/go/quickstart) (5 min)
- [Schema & migrations](https://repost.sh/docs/send/go/generation) (15 min)
- [Add Repost to an existing project](https://repost.sh/docs/send/go/existing-project) (15 min)

A runnable example lives in [`examples/go`](https://github.com/repost-sh/monorepo/tree/main/examples/go).

## Support

- [GitHub](https://github.com/repost-sh/monorepo)
- [Documentation](https://repost.sh/docs)
