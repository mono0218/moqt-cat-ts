import { describe, expect, it } from "vitest";

import { encodeCbor, type Cbor } from "../src/cbor.ts";
import { toHex } from "./helpers.ts";

const encoded = (value: Cbor) => toHex(encodeCbor(value));

describe("encodeCbor", () => {
  // Vectors from RFC 8949 appendix A.
  it.each<[Cbor, string]>([
    [0, "00"],
    [23, "17"],
    [24, "1818"],
    [255, "18ff"],
    [256, "190100"],
    [65_535, "19ffff"],
    [65_536, "1a00010000"],
    [4_294_967_295, "1affffffff"],
    [4_294_967_296, "1b0000000100000000"],
    [1_000_000_000_000, "1b000000e8d4a51000"],
    [-1, "20"],
    [-10, "29"],
    [-100, "3863"],
    [-1000, "3903e7"],
  ])("encodes the integer %d in the shortest form", (value, expected) => {
    expect(encoded(value)).toBe(expected);
  });

  it("encodes strings, null and containers", () => {
    expect(encoded("")).toBe("60");
    expect(encoded("IETF")).toBe("6449455446");
    expect(encoded("ü")).toBe("62c3bc");
    expect(encoded(Uint8Array.of(1, 2, 3, 4))).toBe("4401020304");
    expect(encoded(null)).toBe("f6");
    expect(encoded([])).toBe("80");
    expect(encoded([1, [2, 3], [4, 5]])).toBe("8301820203820405");
    expect(encoded(new Map())).toBe("a0");
    expect(encoded({ tag: 1, value: 1_363_896_240 })).toBe("c11a514b67b0");
  });

  it("writes map entries in insertion order", () => {
    expect(encoded(new Map([[1, 2], [3, 4]]))).toBe("a201020304");
    expect(encoded(new Map([[3, 4], [1, 2]]))).toBe("a203040102");
  });

  it("refuses numbers that are not safe integers", () => {
    expect(() => encodeCbor(1.5)).toThrow(RangeError);
    expect(() => encodeCbor(Number.NaN)).toThrow(RangeError);
    expect(() => encodeCbor(2 ** 53)).toThrow(RangeError);
  });
});
