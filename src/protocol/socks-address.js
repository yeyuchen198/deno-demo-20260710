import { decodeUtf8, encodeUtf8 } from "../utils/bytes.js";

export const SOCKS_ATYP_IPV4 = 0x01;
export const SOCKS_ATYP_DOMAIN = 0x03;
export const SOCKS_ATYP_IPV6 = 0x04;

function parseIpv4(bytes) {
  return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
}

function parseIpv6(bytes) {
  const parts = [];
  for (let i = 0; i < 16; i += 2) {
    parts.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  }
  return parts.join(":");
}

export async function readSocksAddress(reader) {
  const atyp = (await reader.readExact(1))[0];
  let host;
  if (atyp === SOCKS_ATYP_IPV4) {
    host = parseIpv4(await reader.readExact(4));
  } else if (atyp === SOCKS_ATYP_DOMAIN) {
    const length = (await reader.readExact(1))[0];
    host = decodeUtf8(await reader.readExact(length));
  } else if (atyp === SOCKS_ATYP_IPV6) {
    host = parseIpv6(await reader.readExact(16));
  } else {
    throw new Error(`unsupported SocksAddr type: ${atyp}`);
  }
  const portBytes = await reader.readExact(2);
  const port = (portBytes[0] << 8) | portBytes[1];
  return { host, port, atyp };
}

export function encodeSocksAddress(host, port) {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  if (ipv4) {
    const parts = host.split(".").map((part) => Number.parseInt(part, 10));
    if (parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) {
      return withPort(Uint8Array.from([SOCKS_ATYP_IPV4, ...parts]), port);
    }
  }
  const domain = encodeUtf8(host);
  if (domain.byteLength > 255) {
    throw new Error("domain SocksAddr is too long");
  }
  return withPort(Uint8Array.from([SOCKS_ATYP_DOMAIN, domain.byteLength, ...domain]), port);
}

function withPort(prefix, port) {
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`invalid port: ${port}`);
  }
  const out = new Uint8Array(prefix.byteLength + 2);
  out.set(prefix);
  out[out.length - 2] = (port >> 8) & 0xff;
  out[out.length - 1] = port & 0xff;
  return out;
}
