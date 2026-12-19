import { describe, expect, it } from "vitest";

import {
  importEs256PrivateKey,
  mintMoqtCat,
  MoqtAction,
  PUBLISHER_ACTIONS,
  SUBSCRIBER_ACTIONS,
  toBase64Url,
} from "../src/index.ts";

const hex = (text: string) =>
  Uint8Array.from(text.replaceAll(" ", "").match(/../gu) ?? [], (byte) => Number.parseInt(byte, 16));
const ascii = (text: string) => new TextEncoder().encode(text);
const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const toHex = (data: Uint8Array) => Array.from(data, (b) => b.toString(16).padStart(2, "0")).join("");

const keyPair = async () => {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, [
    "sign",
    "verify",
  ]);
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const pem = `-----BEGIN PRIVATE KEY-----\n${btoa(String.fromCharCode(...pkcs8))}\n-----END PRIVATE KEY-----\n`;
  return { pair, pem };
};

const ISSUED_AT = new Date(1_800_000_000_000);

describe("mintMoqtCat", () => {
  it("encodes the claims and a verifiable ES256 COSE_Sign1", async () => {
    const { pair, pem } = await keyPair();
    const token = await mintMoqtCat({
      audience: "relay-id",
      expiresIn: 3600,
      issuedAt: ISSUED_AT,
      issuer: "issuer",
      key: await importEs256PrivateKey(pem),
      scopes: [{ actions: SUBSCRIBER_ACTIONS, namespace: ["live", "1234"] }],
    });

    const payload = concat(
      hex("a5 01 66"),
      ascii("issuer"),
      hex("03 81 68"),
      ascii("relay-id"),
      hex("04 1a 6b 49 e0 10"),
      hex("06 1a 6b 49 d2 00"),
      hex("19 0147 82 81 81 00 82 84 03 04 07 08 82 44"),
      ascii("live"),
      hex("44"),
      ascii("1234"),
    );
    const protectedHeader = hex("a1 01 26");
    const head = concat(
      hex("d2 84 43"),
      protectedHeader,
      hex("a0 58"),
      Uint8Array.of(payload.length),
      payload,
      hex("58 40"),
    );
    expect(toHex(token.subarray(0, head.length))).toBe(toHex(head));
    expect(token.length).toBe(head.length + 64);

    const signingInput = concat(
      hex("84 6a"),
      ascii("Signature1"),
      hex("43"),
      protectedHeader,
      hex("40 58"),
      Uint8Array.of(payload.length),
      payload,
    );
    const verified = await crypto.subtle.verify(
      { hash: "SHA-256", name: "ECDSA" },
      pair.publicKey,
      token.subarray(head.length),
      signingInput,
    );
    expect(verified).toBe(true);
  });

  it("encodes prefix, suffix, a closed namespace and a track match", async () => {
    const { pem } = await keyPair();
    const token = await mintMoqtCat({
      expiresIn: 60,
      grantSetup: false,
      issuedAt: ISSUED_AT,
      key: await importEs256PrivateKey(pem),
      scopes: [
        {
          actions: PUBLISHER_ACTIONS,
          exactNamespace: true,
          namespace: [{ prefix: "li" }, { suffix: "34" }],
          track: "video",
        },
        { actions: [MoqtAction.Subscribe], track: { prefix: "tile/" } },
      ],
    });
    const moqt = concat(
      hex("19 0147 82"),
      hex("83 82 02 06 83 82 01 42"),
      ascii("li"),
      hex("82 02 42"),
      ascii("34"),
      hex("f6 45"),
      ascii("video"),
      hex("83 81 04 80 82 01 45"),
      ascii("tile/"),
    );
    expect(toHex(token)).toContain(toHex(moqt));
  });

  it("puts kid in the protected header and sub, nbf and cti in the claims", async () => {
    const { pem } = await keyPair();
    const token = await mintMoqtCat({
      expiresAt: new Date(1_800_000_600_000),
      issuedAt: ISSUED_AT,
      key: await importEs256PrivateKey(pem),
      keyId: "k1",
      notBefore: ISSUED_AT,
      scopes: [],
      subject: "user",
      tokenId: "t",
    });
    expect(toHex(token)).toContain(toHex(hex("a2 01 26 04 42 6b 31")));
    expect(toHex(token)).toContain(
      toHex(concat(hex("a6 02 64"), ascii("user"), hex("04 1a 6b 49 d4 58 05 1a 6b 49 d2 00 06 1a 6b 49 d2 00 07 41 74"))),
    );
  });

  it("refuses a token without an expiry, an empty scope or a non-ES256 key", async () => {
    const { pem } = await keyPair();
    const key = await importEs256PrivateKey(pem);
    await expect(mintMoqtCat({ key, scopes: [] })).rejects.toThrow(/expiresIn or expiresAt/u);
    await expect(
      mintMoqtCat({ expiresIn: 60, key, scopes: [{ actions: [] }] }),
    ).rejects.toThrow(/at least one action/u);
    const hmac = await crypto.subtle.generateKey({ hash: "SHA-256", name: "HMAC" }, false, ["sign"]);
    await expect(mintMoqtCat({ expiresIn: 60, key: hmac, scopes: [] })).rejects.toThrow(/ECDSA/u);
  });
});

describe("importEs256PrivateKey", () => {
  it("accepts a JWK", async () => {
    const { pair } = await keyPair();
    const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
    const key = await importEs256PrivateKey(jwk);
    expect(key.algorithm).toMatchObject({ name: "ECDSA", namedCurve: "P-256" });
  });
});

describe("toBase64Url", () => {
  it("uses the url alphabet without padding", () => {
    expect(toBase64Url(hex("fb ff fe"))).toBe("-__-");
    expect(toBase64Url(hex("ff"))).toBe("_w");
  });
});
