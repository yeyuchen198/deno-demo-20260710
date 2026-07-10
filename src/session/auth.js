import { bytesEqual } from "../utils/bytes.js";
import { sha256Utf8 } from "../utils/hash.js";

export async function authenticateServerConnection(reader, passwordHash) {
  const expected = passwordHash instanceof Uint8Array
    ? passwordHash
    : await sha256Utf8(passwordHash);

  const actual = await reader.readExact(32);
  const paddingLenBytes = await reader.readExact(2);
  const paddingLength = (paddingLenBytes[0] << 8) | paddingLenBytes[1];
  if (paddingLength > 0) {
    await reader.readExact(paddingLength);
  }
  return bytesEqual(actual, expected);
}
