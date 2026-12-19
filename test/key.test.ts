import { describe, expect, it } from "vitest";

import { importEs256PrivateKey } from "../src/index.ts";
import { generateKeyPair } from "./helpers.ts";

const ES256_SIGNING_KEY = {
  algorithm: { name: "ECDSA", namedCurve: "P-256" },
  extractable: false,
  type: "private",
  usages: ["sign"],
};

describe("importEs256PrivateKey", () => {
  it("accepts a PKCS#8 PEM", async () => {
    const { privateKeyPem } = await generateKeyPair();
    expect(await importEs256PrivateKey(privateKeyPem)).toMatchObject(ES256_SIGNING_KEY);
  });

  it("accepts a JWK", async () => {
    const { privateKey } = await generateKeyPair();
    const jwk = await crypto.subtle.exportKey("jwk", privateKey);
    expect(await importEs256PrivateKey(jwk)).toMatchObject(ES256_SIGNING_KEY);
  });

  it("explains how to convert a PEM that is not PKCS#8", async () => {
    const sec1 = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
    await expect(importEs256PrivateKey(sec1)).rejects.toThrow(/openssl pkcs8 -topk8/u);
  });
});
