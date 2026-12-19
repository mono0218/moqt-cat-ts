import { encodeCbor, type Cbor } from "./cbor.ts";
import { encodeScope, MoqtAction, toBytes, type MoqtScope } from "./scope.ts";

/** The MOQT authorization token type for a CAT, carried in SETUP (draft-18 and later). */
export const CAT_TOKEN_TYPE = 1;

export interface MintOptions {
  /** An ECDSA P-256 private key with the `sign` usage (ES256). */
  readonly key: CryptoKey;
  /** `kid` protected header, so a verifier holding several keys can pick the right one. */
  readonly keyId?: string;
  /** `iss` claim. */
  readonly issuer?: string;
  /** `sub` claim. */
  readonly subject?: string;
  /** `aud` claim, such as the relay ID. */
  readonly audience?: string | readonly string[];
  /** Lifetime in seconds from `issuedAt`. Give this or `expiresAt`. */
  readonly expiresIn?: number;
  /** `exp` claim. Give this or `expiresIn`; this one wins when both are given. */
  readonly expiresAt?: Date;
  /** `iat` claim. Defaults to now. */
  readonly issuedAt?: Date;
  /** `nbf` claim. */
  readonly notBefore?: Date;
  /** `cti` claim. */
  readonly tokenId?: string | Uint8Array;
  /** The `moqt` scopes. */
  readonly scopes: readonly MoqtScope[];
  /** Add a scope granting only CLIENT_SETUP, which relays require to admit the session. Defaults to true. */
  readonly grantSetup?: boolean;
}

/** CWT claim keys (RFC 8392), plus `moqt` from draft-ietf-moq-c4m. */
const Claim = {
  iss: 1,
  sub: 2,
  aud: 3,
  exp: 4,
  nbf: 5,
  iat: 6,
  cti: 7,
  moqt: 327,
} as const;

/** COSE header parameters and values (RFC 9052, RFC 9053). */
const Header = { alg: 1, kid: 4 } as const;
const ALG_ES256 = -7;
const COSE_SIGN1_TAG = 18;

const ES256 = { name: "ECDSA", hash: "SHA-256" } as const;

const assertEs256SigningKey = (key: CryptoKey): void => {
  const { name, namedCurve } = key.algorithm as EcKeyAlgorithm;
  if (name !== "ECDSA" || namedCurve !== "P-256" || !key.usages.includes("sign")) {
    throw new TypeError("The key must be an ECDSA P-256 private key with the sign usage");
  }
};

/** Seconds since the Unix epoch, as CWT dates are. */
const toNumericDate = (date: Date, option: string): number => {
  const seconds = Math.floor(date.getTime() / 1000);
  if (Number.isNaN(seconds)) {
    throw new TypeError(`${option} is not a valid date`);
  }
  return seconds;
};

const expiry = ({ expiresAt, expiresIn }: MintOptions, issuedAt: number): number => {
  if (expiresAt !== undefined) {
    return toNumericDate(expiresAt, "expiresAt");
  }
  if (expiresIn === undefined) {
    throw new TypeError("Give expiresIn or expiresAt: relays refuse a CAT without exp");
  }
  if (!(expiresIn > 0) || !Number.isFinite(expiresIn)) {
    throw new TypeError("expiresIn must be a positive number of seconds");
  }
  return issuedAt + Math.floor(expiresIn);
};

/** The claims, in ascending key order as deterministic CBOR wants (RFC 8949 section 4.2.1). */
const encodeClaims = (options: MintOptions): Map<number, Cbor> => {
  const { issuer, subject, audience, notBefore, tokenId, scopes, grantSetup = true } = options;
  const issuedAt = toNumericDate(options.issuedAt ?? new Date(), "issuedAt");
  const claims = new Map<number, Cbor>();
  if (issuer !== undefined) {
    claims.set(Claim.iss, issuer);
  }
  if (subject !== undefined) {
    claims.set(Claim.sub, subject);
  }
  if (audience !== undefined) {
    claims.set(Claim.aud, typeof audience === "string" ? [audience] : audience);
  }
  claims.set(Claim.exp, expiry(options, issuedAt));
  if (notBefore !== undefined) {
    claims.set(Claim.nbf, toNumericDate(notBefore, "notBefore"));
  }
  claims.set(Claim.iat, issuedAt);
  if (tokenId !== undefined) {
    claims.set(Claim.cti, toBytes(tokenId));
  }

  const moqt = scopes.map(encodeScope);
  if (grantSetup) {
    moqt.unshift([[MoqtAction.ClientSetup]]);
  }
  if (moqt.length === 0) {
    throw new TypeError("Give at least one MOQT scope");
  }
  claims.set(Claim.moqt, moqt);
  return claims;
};

const encodeProtectedHeader = ({ keyId }: MintOptions): Map<number, Cbor> => {
  const header = new Map<number, Cbor>([[Header.alg, ALG_ES256]]);
  if (keyId !== undefined) {
    header.set(Header.kid, toBytes(keyId));
  }
  return header;
};

/**
 * Mint a Common Access Token for MOQT as a COSE_Sign1 (ES256) and return its bytes.
 * Present it in SETUP as an authorization token of type {@link CAT_TOKEN_TYPE}.
 */
export const mintMoqtCat = async (options: MintOptions): Promise<Uint8Array<ArrayBuffer>> => {
  assertEs256SigningKey(options.key);
  const protectedHeader = encodeCbor(encodeProtectedHeader(options));
  const payload = encodeCbor(encodeClaims(options));

  // Sig_structure (RFC 9052 section 4.4), with empty external_aad.
  const toBeSigned = encodeCbor(["Signature1", protectedHeader, new Uint8Array(), payload]);
  // WebCrypto returns the signature as r || s, which is the form COSE uses.
  const signature = new Uint8Array(await crypto.subtle.sign(ES256, options.key, toBeSigned));

  const unprotectedHeader = new Map<number, Cbor>();
  return encodeCbor({
    tag: COSE_SIGN1_TAG,
    value: [protectedHeader, unprotectedHeader, payload, signature],
  });
};
