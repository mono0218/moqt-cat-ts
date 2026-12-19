import { describe, expect, it } from "vitest";

import { toBase64Url } from "../src/index.ts";
import { hex } from "./helpers.ts";

describe("toBase64Url", () => {
  it("uses the url alphabet without padding", () => {
    expect(toBase64Url(hex("fb ff fe"))).toBe("-__-");
    expect(toBase64Url(hex("ff"))).toBe("_w");
    expect(toBase64Url(new Uint8Array())).toBe("");
  });
});
