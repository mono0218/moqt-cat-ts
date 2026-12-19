export type Cbor =
  | number
  | string
  | Uint8Array
  | null
  | readonly Cbor[]
  | { readonly pairs: readonly (readonly [number, Cbor])[] }
  | { readonly tag: number; readonly value: Cbor };

const MAJOR = { array: 4, bytes: 2, map: 5, negative: 1, tag: 6, text: 3, unsigned: 0 } as const;

const NULL = 0xf6;

const writeHead = (out: number[], major: number, n: number) => {
  if (!Number.isSafeInteger(n) || n < 0) {
    throw new RangeError(`CBOR argument out of range: ${n}`);
  }
  if (n < 24) {
    out.push(major * 32 + n);
    return;
  }
  const width = n < 2 ** 8 ? 1 : n < 2 ** 16 ? 2 : n < 2 ** 32 ? 4 : 8;
  out.push(major * 32 + { 1: 24, 2: 25, 4: 26, 8: 27 }[width]);
  for (let i = width - 1; i >= 0; i--) {
    out.push(Math.floor(n / 256 ** i) % 256);
  }
};

const writeBytes = (out: number[], bytes: Uint8Array) => {
  for (const byte of bytes) {
    out.push(byte);
  }
};

const write = (out: number[], value: Cbor): void => {
  if (value === null) {
    out.push(NULL);
  } else if (typeof value === "number") {
    if (value < 0) {
      writeHead(out, MAJOR.negative, -1 - value);
    } else {
      writeHead(out, MAJOR.unsigned, value);
    }
  } else if (typeof value === "string") {
    const bytes = new TextEncoder().encode(value);
    writeHead(out, MAJOR.text, bytes.length);
    writeBytes(out, bytes);
  } else if (value instanceof Uint8Array) {
    writeHead(out, MAJOR.bytes, value.length);
    writeBytes(out, value);
  } else if ("pairs" in value) {
    writeHead(out, MAJOR.map, value.pairs.length);
    for (const [key, item] of value.pairs) {
      write(out, key);
      write(out, item);
    }
  } else if ("tag" in value) {
    writeHead(out, MAJOR.tag, value.tag);
    write(out, value.value);
  } else {
    writeHead(out, MAJOR.array, value.length);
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
