/** Encode bytes as unpadded base64url, the usual text form of a CAT. */
export const toBase64Url = (data: Uint8Array): string => {
  let binary = "";
  for (const byte of data) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
};
