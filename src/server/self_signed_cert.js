import { encodeUtf8 } from "../utils/bytes.js";

const OID_ECDSA_WITH_SHA256 = "1.2.840.10045.4.3.2";
const OID_COMMON_NAME = "2.5.4.3";

export async function generateSelfSignedCertificate(options = {}) {
  const commonName = options.commonName ?? "anytls.local";
  const days = options.days ?? 365;
  const cryptoImpl = await getCrypto();
  const keyPair = await cryptoImpl.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );

  const spki = new Uint8Array(await cryptoImpl.subtle.exportKey("spki", keyPair.publicKey));
  const pkcs8 = new Uint8Array(await cryptoImpl.subtle.exportKey("pkcs8", keyPair.privateKey));
  const now = new Date();
  const notBefore = new Date(now.getTime() - 60 * 60 * 1000);
  const notAfter = new Date(now.getTime() + days * 24 * 60 * 60 * 1000);
  const serial = randomSerial(cryptoImpl);

  const algorithm = sequence(oid(OID_ECDSA_WITH_SHA256));
  const name = distinguishedName(commonName);
  const tbsCertificate = sequence(
    explicit(0, integer(2)),
    integer(serial),
    algorithm,
    name,
    sequence(utcTime(notBefore), utcTime(notAfter)),
    name,
    spki,
  );

  const rawSignature = new Uint8Array(await cryptoImpl.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    keyPair.privateKey,
    tbsCertificate,
  ));
  const signature = rawSignature[0] === 0x30 ? rawSignature : ecdsaRawToDer(rawSignature);

  const certificate = sequence(
    tbsCertificate,
    algorithm,
    bitString(signature),
  );

  return {
    cert: pem("CERTIFICATE", certificate),
    key: pem("PRIVATE KEY", pkcs8),
  };
}

async function getCrypto() {
  if (globalThis.crypto?.subtle) return globalThis.crypto;
  const nodeCrypto = await import("node:crypto");
  return nodeCrypto.webcrypto;
}

function randomSerial(cryptoImpl) {
  const serial = new Uint8Array(16);
  cryptoImpl.getRandomValues(serial);
  serial[0] &= 0x7f;
  if (serial.every((byte) => byte === 0)) serial[15] = 1;
  return serial;
}

function distinguishedName(commonName) {
  return sequence(
    set(sequence(
      oid(OID_COMMON_NAME),
      utf8String(commonName),
    )),
  );
}

function ecdsaRawToDer(raw) {
  if (raw.byteLength % 2 !== 0) {
    throw new Error("invalid raw ECDSA signature length");
  }
  const half = raw.byteLength / 2;
  return sequence(
    integer(raw.slice(0, half)),
    integer(raw.slice(half)),
  );
}

function pem(label, der) {
  const body = base64(der).replace(/.{1,64}/g, "$&\n").trimEnd();
  return `-----BEGIN ${label}-----\n${body}\n-----END ${label}-----\n`;
}

function base64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function sequence(...items) {
  return der(0x30, concat(items));
}

function set(...items) {
  return der(0x31, concat(items));
}

function explicit(index, item) {
  return der(0xa0 + index, item);
}

function integer(value) {
  let bytes;
  if (typeof value === "number") {
    bytes = new Uint8Array([value]);
  } else {
    bytes = value;
  }
  let start = 0;
  while (start < bytes.byteLength - 1 && bytes[start] === 0) start++;
  let content = bytes.slice(start);
  if (content[0] & 0x80) {
    const padded = new Uint8Array(content.byteLength + 1);
    padded.set(content, 1);
    content = padded;
  }
  return der(0x02, content);
}

function oid(value) {
  const parts = value.split(".").map((part) => Number.parseInt(part, 10));
  const bytes = [parts[0] * 40 + parts[1]];
  for (const part of parts.slice(2)) {
    const stack = [part & 0x7f];
    let n = part >>> 7;
    while (n > 0) {
      stack.push((n & 0x7f) | 0x80);
      n >>>= 7;
    }
    bytes.push(...stack.reverse());
  }
  return der(0x06, new Uint8Array(bytes));
}

function utf8String(value) {
  return der(0x0c, encodeUtf8(value));
}

function utcTime(date) {
  const year = date.getUTCFullYear() % 100;
  const value = [
    year.toString().padStart(2, "0"),
    (date.getUTCMonth() + 1).toString().padStart(2, "0"),
    date.getUTCDate().toString().padStart(2, "0"),
    date.getUTCHours().toString().padStart(2, "0"),
    date.getUTCMinutes().toString().padStart(2, "0"),
    date.getUTCSeconds().toString().padStart(2, "0"),
    "Z",
  ].join("");
  return der(0x17, encodeUtf8(value));
}

function bitString(bytes) {
  const content = new Uint8Array(bytes.byteLength + 1);
  content.set(bytes, 1);
  return der(0x03, content);
}

function der(tag, content) {
  const length = derLength(content.byteLength);
  const out = new Uint8Array(1 + length.byteLength + content.byteLength);
  out[0] = tag;
  out.set(length, 1);
  out.set(content, 1 + length.byteLength);
  return out;
}

function derLength(length) {
  if (length < 0x80) return new Uint8Array([length]);
  const bytes = [];
  let n = length;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>>= 8;
  }
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function concat(items) {
  const length = items.reduce((total, item) => total + item.byteLength, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const item of items) {
    out.set(item, offset);
    offset += item.byteLength;
  }
  return out;
}
