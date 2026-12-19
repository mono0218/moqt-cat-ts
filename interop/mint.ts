import { writeFileSync } from "node:fs";

import {
  mintMoqtCat,
  MoqtAction,
  PUBLISHER_ACTIONS,
  SUBSCRIBER_ACTIONS,
  toBase64Url,
  type MintOptions,
} from "../src/index.ts";

type Check = { action: number; namespace: string[]; track: string | null; allowed: boolean };

const { privateKey, publicKey } = await crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" },
  true,
  ["sign", "verify"],
);
const spki = new Uint8Array(await crypto.subtle.exportKey("spki", publicKey));
const lines = btoa(String.fromCharCode(...spki)).match(/.{1,64}/gu) ?? [];
const publicKeyPem = `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----\n`;

const base = {
  audience: "relay-id",
  expiresIn: 600,
  issuer: "https://issuer.example",
  key: privateKey,
} satisfies Partial<MintOptions>;

const cases: { name: string; options: MintOptions; checks: Check[] }[] = [
  {
    checks: [
      { action: MoqtAction.ClientSetup, allowed: true, namespace: [], track: null },
      { action: MoqtAction.PublishNamespace, allowed: true, namespace: ["live", "1234"], track: null },
      { action: MoqtAction.Publish, allowed: true, namespace: ["live", "1234"], track: "video" },
      { action: MoqtAction.Subscribe, allowed: false, namespace: ["live", "1234"], track: "video" },
      { action: MoqtAction.PublishNamespace, allowed: false, namespace: ["live", "9999"], track: null },
    ],
    name: "publisher on one room",
    options: { ...base, scopes: [{ actions: PUBLISHER_ACTIONS, namespace: ["live", "1234"] }] },
  },
  {
    checks: [
      { action: MoqtAction.Subscribe, allowed: true, namespace: ["live", "1234"], track: "tile/a" },
      { action: MoqtAction.Fetch, allowed: true, namespace: ["live", "1234"], track: "tile/a" },
      { action: MoqtAction.Subscribe, allowed: false, namespace: ["live", "1234"], track: "audio" },
      { action: MoqtAction.Subscribe, allowed: true, namespace: ["live-2", "x"], track: "tile/b" },
      { action: MoqtAction.Subscribe, allowed: false, namespace: ["vod", "x"], track: "tile/b" },
      { action: MoqtAction.Publish, allowed: false, namespace: ["live", "1234"], track: "tile/a" },
    ],
    name: "subscriber with prefix matches",
    options: {
      ...base,
      keyId: "key-1",
      scopes: [
        { actions: SUBSCRIBER_ACTIONS, namespace: [{ prefix: "live" }], track: { prefix: "tile/" } },
      ],
      subject: "viewer",
      tokenId: "token-1",
    },
  },
  {
    checks: [
      { action: MoqtAction.Subscribe, allowed: true, namespace: ["a", "b"], track: "x" },
      { action: MoqtAction.Subscribe, allowed: false, namespace: ["a", "b", "c"], track: "x" },
      { action: MoqtAction.Subscribe, allowed: true, namespace: ["z", "b"], track: "x.mp4" },
      { action: MoqtAction.Subscribe, allowed: false, namespace: ["z", "c"], track: "x.mp4" },
    ],
    name: "closed namespace and suffix",
    options: {
      ...base,
      scopes: [
        { actions: [MoqtAction.Subscribe], exactNamespace: true, namespace: ["a", "b"] },
        { actions: [MoqtAction.Subscribe], namespace: [{ suffix: "z" }, { suffix: "b" }], track: { suffix: ".mp4" } },
      ],
    },
  },
];

const tokens = [];
for (const { name, options, checks } of cases) {
  tokens.push({ checks, name, token: toBase64Url(await mintMoqtCat(options)) });
}
writeFileSync(
  new URL("tokens.json", import.meta.url),
  JSON.stringify({ audience: base.audience, cases: tokens, issuer: base.issuer, publicKeyPem }, null, 2),
);
console.log(`minted ${tokens.length} tokens`);
