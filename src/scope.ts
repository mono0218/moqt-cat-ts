import type { Cbor } from "./cbor.ts";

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

/**
 * How one namespace field or a track name is matched: a string or bytes for an exact match,
 * or `{ prefix }` / `{ suffix }`.
 */
export type Match =
  | string
  | Uint8Array
  | { readonly prefix: string | Uint8Array }
  | { readonly suffix: string | Uint8Array };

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

const MatchType = { prefix: 1, suffix: 2 } as const;

export const toBytes = (value: string | Uint8Array): Uint8Array =>
  typeof value === "string" ? new TextEncoder().encode(value) : value;

/** An exact match is the bare byte string; the others are `[type, bytes]`. */
const encodeMatch = (match: Match): Cbor => {
  if (typeof match === "string" || match instanceof Uint8Array) {
    return toBytes(match);
  }
  if ("prefix" in match) {
    return [MatchType.prefix, toBytes(match.prefix)];
  }
  return [MatchType.suffix, toBytes(match.suffix)];
};

/**
 * Encode a scope as `[actions, namespace?, track?]`. Trailing parts that match everything are
 * left out; a `null` after the namespace fields closes the namespace at that depth.
 */
export const encodeScope = ({ actions, namespace = [], exactNamespace, track }: MoqtScope): Cbor => {
  if (actions.length === 0) {
    throw new TypeError("A MOQT scope must grant at least one action");
  }
  const fields: Cbor[] = namespace.map(encodeMatch);
  if (exactNamespace) {
    fields.push(null);
  }
  if (track !== undefined) {
    return [actions, fields, encodeMatch(track)];
  }
  return fields.length > 0 ? [actions, fields] : [actions];
};
