/**
 * The subset of CBOR (RFC 8949) that a CAT needs: integers, text and byte strings, null,
 * arrays, integer-keyed maps and tags.
 *
 * Map entries are written in insertion order, so the caller decides the key order.
 */
export type Cbor =
  | number
  | string
  | Uint8Array
  | null
  | readonly Cbor[]
  | Map<number, Cbor>
  | CborTag;

export interface CborTag {
  readonly tag: number;
  readonly value: Cbor;
}

const Major = {
  unsigned: 0,
  negative: 1,
  bytes: 2,
  text: 3,
  array: 4,
  map: 5,
  tag: 6,
} as const;

const NULL = 0xf6;

/** Write a major type and its argument in the shortest form (RFC 8949 section 3). */
const writeHead = (out: number[], major: number, argument: number): void => {
  if (!Number.isSafeInteger(argument) || argument < 0) {
    throw new RangeError(`CBOR cannot encode ${argument} as an integer or a length`);
  }
  const type = major * 32;
  if (argument < 24) {
    out.push(type + argument);
    return;
  }
  const [additional, width] =
    argument < 2 ** 8 ? [24, 1] : argument < 2 ** 16 ? [25, 2] : argument < 2 ** 32 ? [26, 4] : [27, 8];
  out.push(type + additional);
  // Division instead of shifts: the argument may be wider than 32 bits.
  for (let place = width - 1; place >= 0; place--) {
    out.push(Math.floor(argument / 256 ** place) % 256);
  }
};

const writeString = (out: number[], major: number, bytes: Uint8Array): void => {
  writeHead(out, major, bytes.length);
  for (const byte of bytes) {
    out.push(byte);
  }
};

const write = (out: number[], value: Cbor): void => {
  if (value === null) {
    out.push(NULL);
  } else if (typeof value === "number") {
    if (value < 0) {
      writeHead(out, Major.negative, -1 - value);
    } else {
      writeHead(out, Major.unsigned, value);
    }
  } else if (typeof value === "string") {
    writeString(out, Major.text, new TextEncoder().encode(value));
  } else if (value instanceof Uint8Array) {
    writeString(out, Major.bytes, value);
  } else if (value instanceof Map) {
    writeHead(out, Major.map, value.size);
    for (const [key, item] of value) {
      write(out, key);
      write(out, item);
    }
  } else if ("tag" in value) {
    writeHead(out, Major.tag, value.tag);
    write(out, value.value);
  } else {
    writeHead(out, Major.array, value.length);
    for (const item of value) {
      write(out, item);
    }
  }
};

export const encodeCbor = (value: Cbor): Uint8Array<ArrayBuffer> => {
  const out: number[] = [];
  write(out, value);
  return Uint8Array.from(out);
};
