import { readSocksAddress } from "../protocol/socks-address.js";
import { concatBytes, decodeUtf8, encodeUtf8 } from "../utils/bytes.js";
import { isExpectedPipeClose, logUnexpectedDebug } from "./errors.js";

export const UOT_MAGIC_ADDRESS = "sp.v2.udp-over-tcp.arpa";
export const UDP_POLICY_FORWARD = "forward";
export const UDP_POLICY_REJECT = "reject";
export const UDP_POLICY_REJECT_QUIC = "reject-quic";

const UOT_ATYP_IPV4 = 0x00;
const UOT_ATYP_IPV6 = 0x01;
const UOT_ATYP_DOMAIN = 0x02;
const QUIC_PORTS = new Set([443]);

export async function proxyUdpOverTcp(stream, streamReader, options) {
  const logger = options.logger ?? console;
  const udpPolicy = normalizeUdpPolicy(options.udpPolicy);
  const createUdpSocket = options.createUdpSocket;
  if (typeof createUdpSocket !== "function") {
    const error = new Error("UDP-over-TCP v2 requires a UDP-capable runtime");
    await stream.handshakeFailure(error);
    await stream.close();
    return;
  }

  let udp = null;
  try {
    const request = await readUotRequest(streamReader);
    if (request.isConnect || request.destination.port > 0) {
      assertUdpAllowed(request.destination, udpPolicy);
    }

    udp = await createUdpSocket();
    await stream.handshakeSuccess();

    const upstream = pumpUotInputToUdp(streamReader, udp, request, {
      udpPolicy,
      onError: (error) => logUnexpectedDebug(logger, "uot input failed:", error),
    });
    const downstream = pumpUdpToUotOutput(udp, stream, request, {
      onError: (error) => logUnexpectedDebug(logger, "uot output failed:", error),
    });
    await Promise.race([upstream, downstream]);
  } catch (error) {
    logUnexpectedDebug(logger, "UoT failed:", error);
    await stream.handshakeFailure(error);
  } finally {
    try {
      udp?.close?.();
    } catch {
      // ignore
    }
    try {
      await stream.close();
    } catch {
      // ignore
    }
  }
}

export async function readUotRequest(reader) {
  const isConnect = (await reader.readExact(1))[0] !== 0;
  const destination = await readSocksAddress(reader);
  return { isConnect, destination };
}

async function pumpUotInputToUdp(reader, udp, request, options = {}) {
  try {
    while (true) {
      const destination = request.isConnect
        ? request.destination
        : await readUotAddress(reader);
      assertUdpAllowed(destination, options.udpPolicy);
      const length = await readUint16(reader);
      const packet = await reader.readExact(length);
      await udp.send(packet, destination);
    }
  } catch (error) {
    if (!isExpectedPipeClose(error)) {
      options.onError?.(error);
    }
  }
}

export function normalizeUdpPolicy(value) {
  switch (value) {
    case UDP_POLICY_FORWARD:
    case UDP_POLICY_REJECT:
    case UDP_POLICY_REJECT_QUIC:
      return value;
    case undefined:
    case null:
    case "":
      return UDP_POLICY_REJECT_QUIC;
    default:
      throw new Error(`invalid UDP policy: ${value}`);
  }
}

export function isUdpAllowed(destination, udpPolicy = UDP_POLICY_REJECT_QUIC) {
  const policy = normalizeUdpPolicy(udpPolicy);
  if (policy === UDP_POLICY_FORWARD) return true;
  if (policy === UDP_POLICY_REJECT) return false;
  return !QUIC_PORTS.has(destination.port);
}

export function assertUdpAllowed(destination, udpPolicy = UDP_POLICY_REJECT_QUIC) {
  if (isUdpAllowed(destination, udpPolicy)) return;
  const target = destination?.host ? `${destination.host}:${destination.port}` : "unknown";
  const policy = normalizeUdpPolicy(udpPolicy);
  if (policy === UDP_POLICY_REJECT_QUIC) {
    throw new Error(`UDP/443 QUIC is disabled for ${target}; use TCP fallback`);
  }
  throw new Error(`UDP proxy is disabled for ${target}`);
}

async function pumpUdpToUotOutput(udp, stream, request, options = {}) {
  try {
    while (true) {
      const packet = await udp.receive();
      const length = encodeUint16(packet.data.byteLength);
      const prefix = request.isConnect
        ? length
        : concatBytes([encodeUotAddress(packet.address.host, packet.address.port), length]);
      await stream.write(concatBytes([prefix, packet.data]));
    }
  } catch (error) {
    if (!isExpectedPipeClose(error)) {
      options.onError?.(error);
    }
  }
}


async function readUint16(reader) {
  const bytes = await reader.readExact(2);
  return (bytes[0] << 8) | bytes[1];
}

function encodeUint16(value) {
  if (!Number.isInteger(value) || value < 0 || value > 65535) {
    throw new Error(`invalid uint16: ${value}`);
  }
  return Uint8Array.from([(value >> 8) & 0xff, value & 0xff]);
}

export async function readUotAddress(reader) {
  const atyp = (await reader.readExact(1))[0];
  let host;
  if (atyp === UOT_ATYP_IPV4) {
    const bytes = await reader.readExact(4);
    host = `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
  } else if (atyp === UOT_ATYP_IPV6) {
    const bytes = await reader.readExact(16);
    const parts = [];
    for (let i = 0; i < 16; i += 2) {
      parts.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
    }
    host = parts.join(":");
  } else if (atyp === UOT_ATYP_DOMAIN) {
    const length = (await reader.readExact(1))[0];
    host = decodeUtf8(await reader.readExact(length));
  } else {
    throw new Error(`unsupported UoT address type: ${atyp}`);
  }
  const port = await readUint16(reader);
  return { host, port, atyp };
}

export function encodeUotAddress(host, port) {
  const ipv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(host);
  if (ipv4) {
    const parts = host.split(".").map((part) => Number.parseInt(part, 10));
    if (parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) {
      return withPort(Uint8Array.from([UOT_ATYP_IPV4, ...parts]), port);
    }
  }

  const domain = encodeUtf8(host);
  if (domain.byteLength > 255) {
    throw new Error("UoT domain address is too long");
  }
  return withPort(Uint8Array.from([UOT_ATYP_DOMAIN, domain.byteLength, ...domain]), port);
}

function withPort(prefix, port) {
  const out = new Uint8Array(prefix.byteLength + 2);
  out.set(prefix);
  out[out.length - 2] = (port >> 8) & 0xff;
  out[out.length - 1] = port & 0xff;
  return out;
}

export function createDenoUdpSocket(options = {}) {
  if (typeof Deno === "undefined") {
    throw new Error("Deno UDP sockets are not available");
  }
  const conn = Deno.listenDatagram({
    transport: "udp",
    hostname: options.hostname ?? "0.0.0.0",
    port: options.port ?? 0,
  });
  return {
    async send(data, destination) {
      await conn.send(data, {
        transport: "udp",
        hostname: destination.host,
        port: destination.port,
      });
    },
    async receive() {
      const [data, address] = await conn.receive();
      return {
        data,
        address: {
          host: address.hostname,
          port: address.port,
        },
      };
    },
    close() {
      conn.close();
    },
  };
}
