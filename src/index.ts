import { encodeCbor, type Cbor } from "./cbor.ts";

/** MOQT action codes used in the `moqt` claim (draft-ietf-moq-c4m). */
export const MoqtAction = {
  ClientSetup: 0,
  ServerSetup: 1,
  PublishNamespace: 2,
  SubscribeNamespace: 3,
  Subscribe: 4,
  RequestUpdate: 5,
  Publish: 6,
  Fetch: 7,
  TrackStatus: 8,
} as const;

export type MoqtAction = (typeof MoqtAction)[keyof typeof MoqtAction];

/** Actions a publisher needs: PUBLISH_NAMESPACE and PUBLISH. */
export const PUBLISHER_ACTIONS: readonly MoqtAction[] = [
  MoqtAction.PublishNamespace,
  MoqtAction.Publish,
];

/** Actions a subscriber needs: SUBSCRIBE_NAMESPACE, SUBSCRIBE, FETCH and TRACK_STATUS. */
export const SUBSCRIBER_ACTIONS: readonly MoqtAction[] = [
  MoqtAction.SubscribeNamespace,
  MoqtAction.Subscribe,
  MoqtAction.Fetch,
  MoqtAction.TrackStatus,
];

/** The MOQT authorization token type for a CAT, carried in SETUP (draft-18 and later). */
export const CAT_TOKEN_TYPE = 1;

type Bytes = string | Uint8Array;

/**
 * How one namespace field or a track name is matched: a string or bytes for an exact match,
 * or `{ prefix }` / `{ suffix }`.
 */
export type Match = Bytes | { readonly prefix: Bytes } | { readonly suffix: Bytes };

export interface MoqtScope {
  /** The actions this scope grants. At least one. */
  readonly actions: readonly MoqtAction[];
  /**
   * Matches for the leading namespace tuple fields, one per field. Fields past the list are
   * not checked, so `["live"]` covers `live/*`. Omit to cover every namespace.
   */
  readonly namespace?: readonly Match[];
  /** Require the namespace to end after the listed fields, so deeper namespaces are refused. */
  readonly exactNamespace?: boolean;
  /** Match for the track name. Omit to cover every track. */
  readonly track?: Match;
}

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
  /** `exp` claim. Give this or `expiresIn`. */
  readonly expiresAt?: Date;
  /** `iat` claim. Defaults to now. */
  readonly issuedAt?: Date;
  /** `nbf` claim. */
  readonly notBefore?: Date;
  /** `cti` claim. */
  readonly tokenId?: Bytes;
  /** The `moqt` scopes. */
  readonly scopes: readonly MoqtScope[];
  /** Add a scope granting only CLIENT_SETUP, which relays require to admit the session. Defaults to true. */
  readonly grantSetup?: boolean;
}

const CLAIM = {
  aud: 3,
  cti: 7,
  exp: 4,
  iat: 6,
  iss: 1,
  moqt: 327,
  nbf: 5,
  sub: 2,
} as const;

const HEADER = { alg: 1, kid: 4 } as const;

const ALG_ES256 = -7;

const COSE_SIGN1_TAG = 18;

const MATCH_TYPE = { prefix: 1, suffix: 2 } as const;

const bytes = (value: Bytes) =>
  typeof value === "string" ? new TextEncoder().encode(value) : value;

const seconds = (date: Date) => Math.floor(date.getTime() / 1000);

const encodeMatch = (match: Match): Cbor => {
  if (typeof match === "string" || match instanceof Uint8Array) {
    return bytes(match);
  }
  if ("prefix" in match) {
    return [MATCH_TYPE.prefix, bytes(match.prefix)];
  }
  return [MATCH_TYPE.suffix, bytes(match.suffix)];
};

const encodeScope = ({ actions, namespace = [], exactNamespace, track }: MoqtScope): Cbor => {
  if (actions.length === 0) {
    throw new TypeError("A MOQT scope must grant at least one action");
  }
  const fields: Cbor[] = namespace.map(encodeMatch);
  if (exactNamespace) {
    fields.push(null);
  }
  const scope: Cbor[] = [[...actions]];
  if (fields.length > 0 || track !== undefined) {
    scope.push(fields);
  }
  if (track !== undefined) {
    scope.push(encodeMatch(track));
  }
  return scope;
};

const expiry = ({ expiresAt, expiresIn }: MintOptions, iat: number) => {
  if (expiresAt) {
    return seconds(expiresAt);
  }
  if (expiresIn !== undefined && expiresIn > 0) {
    return iat + Math.floor(expiresIn);
  }
  throw new TypeError("Give expiresIn or expiresAt: relays refuse a CAT without exp");
};

/**
 * Mint a Common Access Token for MOQT as a COSE_Sign1 (ES256) and return its bytes.
 * Present it in SETUP as an authorization token of type {@link CAT_TOKEN_TYPE}.
 */
export const mintMoqtCat = async (options: MintOptions): Promise<Uint8Array<ArrayBuffer>> => {
  const { key, keyId, issuer, subject, audience, notBefore, tokenId, scopes } = options;
  if (key.algorithm.name !== "ECDSA" || !key.usages.includes("sign")) {
    throw new TypeError("The key must be an ECDSA P-256 private key with the sign usage");
  }
  const iat = seconds(options.issuedAt ?? new Date());
  const claims: [number, Cbor][] = [];
  if (issuer !== undefined) {
    claims.push([CLAIM.iss, issuer]);
  }
  if (subject !== undefined) {
    claims.push([CLAIM.sub, subject]);
  }
  if (audience !== undefined) {
    claims.push([CLAIM.aud, typeof audience === "string" ? [audience] : [...audience]]);
  }
  claims.push([CLAIM.exp, expiry(options, iat)]);
  if (notBefore) {
    claims.push([CLAIM.nbf, seconds(notBefore)]);
  }
  claims.push([CLAIM.iat, iat]);
  if (tokenId !== undefined) {
    claims.push([CLAIM.cti, bytes(tokenId)]);
  }
  const moqt = scopes.map(encodeScope);
  if (options.grantSetup ?? true) {
    moqt.unshift([[MoqtAction.ClientSetup]]);
  }
  if (moqt.length === 0) {
    throw new TypeError("Give at least one MOQT scope");
  }
  claims.push([CLAIM.moqt, moqt]);

  const header: [number, Cbor][] = [[HEADER.alg, ALG_ES256]];
  if (keyId !== undefined) {
    header.push([HEADER.kid, bytes(keyId)]);
  }
  const protectedHeader = encodeCbor({ pairs: header });
  const payload = encodeCbor({ pairs: claims });
  const signingInput = encodeCbor(["Signature1", protectedHeader, new Uint8Array(), payload]);
  const signature = await crypto.subtle.sign(
    { hash: "SHA-256", name: "ECDSA" },
    key,
    signingInput,
  );
  return encodeCbor({
    tag: COSE_SIGN1_TAG,
    value: [protectedHeader, { pairs: [] }, payload, new Uint8Array(signature)],
  });
};

/** Encode bytes as unpadded base64url, the usual text form of a CAT. */
export const toBase64Url = (data: Uint8Array): string => {
  let binary = "";
  for (const byte of data) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
};

/** Import an ES256 signing key from a PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`) or a JWK. */
export const importEs256PrivateKey = async (key: string | JsonWebKey): Promise<CryptoKey> => {
  const algorithm = { name: "ECDSA", namedCurve: "P-256" };
  if (typeof key !== "string") {
    return crypto.subtle.importKey("jwk", key, algorithm, false, ["sign"]);
  }
  const body = key.replaceAll(/-----[A-Z ]+-----|\s/gu, "");
  const der = Uint8Array.from(atob(body), (c) => c.charCodeAt(0));
  return crypto.subtle.importKey("pkcs8", der, algorithm, false, ["sign"]);
};
