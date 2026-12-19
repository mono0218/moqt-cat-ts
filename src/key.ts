const ES256_KEY = { name: "ECDSA", namedCurve: "P-256" } as const;

const PEM_LABEL = /-----BEGIN ([A-Z ]+)-----/u;
const PEM_ARMOR_AND_WHITESPACE = /-----[A-Z ]+-----|\s/gu;

const decodePkcs8Pem = (pem: string): Uint8Array<ArrayBuffer> => {
  const label = PEM_LABEL.exec(pem)?.[1];
  if (label !== undefined && label !== "PRIVATE KEY") {
    throw new TypeError(
      `Expected a PKCS#8 PEM (BEGIN PRIVATE KEY), got BEGIN ${label}. ` +
        "Convert it with: openssl pkcs8 -topk8 -nocrypt",
    );
  }
  const base64 = pem.replaceAll(PEM_ARMOR_AND_WHITESPACE, "");
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
};

/** Import an ES256 signing key from a PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) or a JWK. */
export const importEs256PrivateKey = async (key: string | JsonWebKey): Promise<CryptoKey> => {
  if (typeof key === "string") {
    return crypto.subtle.importKey("pkcs8", decodePkcs8Pem(key), ES256_KEY, false, ["sign"]);
  }
  return crypto.subtle.importKey("jwk", key, ES256_KEY, false, ["sign"]);
};
