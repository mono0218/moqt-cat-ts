# moqt-cat

Mint [Common Access Tokens](https://shop.cta.tech/products/cta-5007) (CAT) for [Media over QUIC Transport](https://datatracker.ietf.org/wg/moq/about/) (MOQT) with WebCrypto.

- Zero dependencies. Runs anywhere WebCrypto does: Cloudflare Workers, browsers, Node.js 20+, Deno and Bun.
- ES256 (ECDSA P-256) COSE_Sign1 tokens with the `moqt` claim from [draft-ietf-moq-c4m](https://datatracker.ietf.org/doc/draft-ietf-moq-c4m/).
- Exact, prefix and suffix matches on namespace fields and track names.

> [!WARNING]
> Both MOQT and CAT-for-MOQT are drafts, and their wire formats still change. This package targets the combination below; check it against your relay before relying on it.

| | Supported |
| --- | --- |
| MOQT | draft-18: the CAT rides SETUP as an authorization token of type 1 |
| `moqt` claim | key 327, encoded as `cat-token` [0.3.0-alpha.2](https://crates.io/crates/cat-token/0.3.0-alpha.2) does (the version Cloudflare's `moq-relay-ietf` verifies with) |
| Signature | ES256 only |
| Verified against | `cat-token` 0.3.0-alpha.2 in CI ([interop](./interop)) |

## Install

```sh
npm install moqt-cat
```

## Usage

```ts
import { importEs256PrivateKey, mintMoqtCat, SUBSCRIBER_ACTIONS, toBase64Url } from "moqt-cat";

const key = await importEs256PrivateKey(env.CAT_SIGNING_KEY); // PKCS#8 PEM or JWK

const token = await mintMoqtCat({
  key,
  issuer: "https://auth.example.com",
  audience: relayId,
  expiresIn: 60 * 60,
  scopes: [{ actions: SUBSCRIBER_ACTIONS, namespace: ["live", roomId] }],
});

const text = toBase64Url(token);
```

Every token also grants `CLIENT_SETUP` in a scope of its own, which relays require to admit the session. Pass `grantSetup: false` to leave it out.

### Scopes

```ts
import { MoqtAction, PUBLISHER_ACTIONS } from "moqt-cat";

const scopes = [
  // Publish anything under live/1234/…
  { actions: PUBLISHER_ACTIONS, namespace: ["live", "1234"] },
  // Subscribe to tracks named tile/… in namespaces starting with "live"
  { actions: [MoqtAction.Subscribe], namespace: [{ prefix: "live" }], track: { prefix: "tile/" } },
  // Exactly vod/movie, not vod/movie/extras
  { actions: [MoqtAction.Fetch], namespace: ["vod", "movie"], exactNamespace: true },
];
```

- Each namespace entry matches one tuple field. Fields past the list are not checked, so `["live"]` covers `live/…`. Omit `namespace` to cover every namespace.
- A string or `Uint8Array` is an exact match; `{ prefix }` and `{ suffix }` match the start or end of the field.
- Omit `track` to cover every track.
- `PUBLISHER_ACTIONS` is `PUBLISH_NAMESPACE` and `PUBLISH`; `SUBSCRIBER_ACTIONS` is `SUBSCRIBE_NAMESPACE`, `SUBSCRIBE`, `FETCH` and `TRACK_STATUS`.

### Options

| Option | Claim | |
| --- | --- | --- |
| `key` | | ECDSA P-256 private `CryptoKey` with the `sign` usage |
| `keyId` | `kid` header | Lets a verifier with several keys pick one |
| `issuer` | `iss` | |
| `subject` | `sub` | |
| `audience` | `aud` | A string or a list |
| `expiresIn` / `expiresAt` | `exp` | Required. Relays may cap the lifetime (Cloudflare: 7 days) |
| `issuedAt` | `iat` | Defaults to now |
| `notBefore` | `nbf` | |
| `tokenId` | `cti` | |
| `scopes` | `moqt` | |

### Keys

```sh
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out cat.key   # keep secret
openssl pkey -in cat.key -pubout -out cat.pub.pem                             # give to the relay
```

## Cloudflare MoQ relays

Cloudflare's draft-18 relays can require a CAT on top of the relay access token:

1. In the relay's **CAT authorization** settings, set the issuer to your `issuer` and add the public key.
2. Set `audience` to the relay ID shown there.
3. Keep `expiresIn` within 7 days.
4. Present the token in SETUP as authorization token type `1` (`CAT_TOKEN_TYPE`). The relay access token still goes in the URL path.

## License

MIT
