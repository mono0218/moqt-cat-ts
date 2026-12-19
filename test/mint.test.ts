import { beforeAll, describe, expect, it } from "vitest";

import {
  mintMoqtCat,
  MoqtAction,
  PUBLISHER_ACTIONS,
  SUBSCRIBER_ACTIONS,
  type MintOptions,
} from "../src/index.ts";
import { ascii, concat, generateKeyPair, hex, toHex } from "./helpers.ts";

/** 0x6b49d200 in seconds. */
const ISSUED_AT = new Date(1_800_000_000_000);

let key: CryptoKey;
let publicKey: CryptoKey;

beforeAll(async () => {
  ({ privateKey: key, publicKey } = await generateKeyPair());
});

const mintHex = async (options: Omit<MintOptions, "key">) =>
  toHex(await mintMoqtCat({ key, ...options }));

describe("mintMoqtCat", () => {
  it("encodes the claims and a verifiable ES256 COSE_Sign1", async () => {
    const token = await mintMoqtCat({
      audience: "relay-id",
      expiresIn: 3600,
      issuedAt: ISSUED_AT,
      issuer: "issuer",
      key,
      scopes: [{ actions: SUBSCRIBER_ACTIONS, namespace: ["live", "1234"] }],
    });

    const protectedHeader = hex("a1 01 26");
    const payload = concat(
      hex("a5"),
      hex("01 66"),
      ascii("issuer"),
      hex("03 81 68"),
      ascii("relay-id"),
      hex("04 1a 6b49e010"),
      hex("06 1a 6b49d200"),
      hex("19 0147 82"),
      hex("81 81 00"),
      hex("82 84 03 04 07 08 82 44"),
      ascii("live"),
      hex("44"),
      ascii("1234"),
    );
    const payloadItem = concat(hex("58"), Uint8Array.of(payload.length), payload);
    const unsigned = concat(hex("d2 84 43"), protectedHeader, hex("a0"), payloadItem, hex("58 40"));
    const signature = token.subarray(unsigned.length);

    expect(toHex(token.subarray(0, unsigned.length))).toBe(toHex(unsigned));
    expect(signature).toHaveLength(64);

    const toBeSigned = concat(
      hex("84 6a"),
      ascii("Signature1"),
      hex("43"),
      protectedHeader,
      hex("40"),
      payloadItem,
    );
    const verified = await crypto.subtle.verify(
      { hash: "SHA-256", name: "ECDSA" },
      publicKey,
      signature,
      toBeSigned,
    );
    expect(verified).toBe(true);
  });

  it("encodes prefix, suffix, a closed namespace and a track match", async () => {
    const token = await mintHex({
      expiresIn: 60,
      grantSetup: false,
      issuedAt: ISSUED_AT,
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
    expect(token).toContain(toHex(moqt));
  });

  it("puts kid in the protected header and sub, nbf and cti in the claims", async () => {
    const token = await mintHex({
      expiresAt: new Date(1_800_000_600_000),
      issuedAt: ISSUED_AT,
      keyId: "k1",
      notBefore: ISSUED_AT,
      scopes: [],
      subject: "user",
      tokenId: "t",
    });
    expect(token).toContain(toHex(hex("a2 01 26 04 42 6b 31")));
    expect(token).toContain(
      toHex(
        concat(
          hex("a6 02 64"),
          ascii("user"),
          hex("04 1a 6b49d458"),
          hex("05 1a 6b49d200"),
          hex("06 1a 6b49d200"),
          hex("07 41 74"),
        ),
      ),
    );
  });

  it("grants CLIENT_SETUP in a scope of its own unless grantSetup is false", async () => {
    const scopes = [{ actions: [MoqtAction.Fetch] }];
    const options = { expiresIn: 60, issuedAt: ISSUED_AT, scopes };
    expect(await mintHex(options)).toContain(toHex(hex("19 0147 82 81 81 00 81 81 07")));
    expect(await mintHex({ ...options, grantSetup: false })).toContain(
      toHex(hex("19 0147 81 81 81 07")),
    );
  });

  it("refuses a token without an expiry", async () => {
    await expect(mintMoqtCat({ key, scopes: [] })).rejects.toThrow(/expiresIn or expiresAt/u);
  });

  it.each([0, -1, Number.NaN, Number.POSITIVE_INFINITY])(
    "refuses expiresIn: %d",
    async (expiresIn) => {
      await expect(mintMoqtCat({ expiresIn, key, scopes: [] })).rejects.toThrow(
        /expiresIn must be a positive number/u,
      );
    },
  );

  it("refuses invalid dates", async () => {
    const invalid = new Date(Number.NaN);
    const base = { expiresIn: 60, key, scopes: [] };
    await expect(mintMoqtCat({ ...base, issuedAt: invalid })).rejects.toThrow(/issuedAt/u);
    await expect(mintMoqtCat({ ...base, notBefore: invalid })).rejects.toThrow(/notBefore/u);
    await expect(mintMoqtCat({ ...base, expiresAt: invalid })).rejects.toThrow(/expiresAt/u);
  });

  it("refuses a scope without actions, and a token without scopes", async () => {
    await expect(
      mintMoqtCat({ expiresIn: 60, key, scopes: [{ actions: [] }] }),
    ).rejects.toThrow(/at least one action/u);
    await expect(
      mintMoqtCat({ expiresIn: 60, grantSetup: false, key, scopes: [] }),
    ).rejects.toThrow(/at least one MOQT scope/u);
  });

  it("refuses a key that is not an ES256 signing key", async () => {
    const options = { expiresIn: 60, scopes: [] };
    const hmac = await crypto.subtle.generateKey({ hash: "SHA-256", name: "HMAC" }, false, ["sign"]);
    const p384 = await generateKeyPair("P-384");
    await expect(mintMoqtCat({ ...options, key: hmac })).rejects.toThrow(/ECDSA P-256/u);
    await expect(mintMoqtCat({ ...options, key: p384.privateKey })).rejects.toThrow(/ECDSA P-256/u);
    await expect(mintMoqtCat({ ...options, key: publicKey })).rejects.toThrow(/ECDSA P-256/u);
  });
});
