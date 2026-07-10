import { DEFAULT_PADDING_SCHEME } from "./constants.js";
import { encodeFrame } from "./frame.js";
import { encodeUtf8 } from "../utils/bytes.js";
import { md5Hex } from "../utils/hash.js";
import { CMD_WASTE, HEADER_SIZE } from "./constants.js";
import { parseSettings } from "./settings.js";

export const CHECK_MARK = -1;

function randomIntInclusive(min, max) {
  if (min === max) return min;
  const range = max - min + 1;
  const bucket = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / range) * range;
  do {
    crypto.getRandomValues(bucket);
  } while (bucket[0] >= limit);
  return min + (bucket[0] % range);
}

export class PaddingFactory {
  constructor(rawScheme = DEFAULT_PADDING_SCHEME) {
    this.rawScheme = rawScheme instanceof Uint8Array ? rawScheme : encodeUtf8(rawScheme);
    this.rawSchemeText = new TextDecoder().decode(this.rawScheme);
    this.md5 = md5Hex(this.rawScheme);
    this.settings = parseSettings(this.rawScheme);
    const stop = Number.parseInt(this.settings.get("stop") ?? "", 10);
    if (!Number.isFinite(stop) || stop < 0) {
      throw new Error("invalid AnyTLS padding scheme: missing stop");
    }
    this.stop = stop;
  }

  generateRecordPayloadSizes(packetNumber) {
    const raw = this.settings.get(String(packetNumber));
    if (!raw) return [];
    const sizes = [];
    for (const part of raw.split(",")) {
      if (part === "c") {
        sizes.push(CHECK_MARK);
        continue;
      }
      const [minRaw, maxRaw] = part.split("-");
      const min = Number.parseInt(minRaw, 10);
      const max = Number.parseInt(maxRaw, 10);
      if (!Number.isFinite(min) || !Number.isFinite(max)) continue;
      const lo = Math.min(min, max);
      const hi = Math.max(min, max);
      if (lo <= 0 || hi <= 0) continue;
      sizes.push(randomIntInclusive(lo, hi));
    }
    return sizes;
  }

  generateAuthPadding() {
    const sizes = this.generateRecordPayloadSizes(0);
    return sizes.length > 0 && sizes[0] > 0 ? new Uint8Array(sizes[0]) : new Uint8Array(0);
  }
}

export function applyServerPadding(packetNumber, payload, paddingFactory) {
  if (!paddingFactory || packetNumber >= paddingFactory.stop) {
    return [payload];
  }
  const sizes = paddingFactory.generateRecordPayloadSizes(packetNumber);
  if (sizes.length === 0) return [payload];

  const chunks = [];
  let remain = payload;
  for (const size of sizes) {
    if (size === CHECK_MARK) {
      if (remain.byteLength === 0) break;
      continue;
    }

    if (remain.byteLength > size) {
      chunks.push(remain.slice(0, size));
      remain = remain.slice(size);
    } else if (remain.byteLength > 0) {
      const paddingLen = size - remain.byteLength - HEADER_SIZE;
      if (paddingLen > 0) {
        const waste = encodeFrame(CMD_WASTE, 0, new Uint8Array(paddingLen));
        const combined = new Uint8Array(remain.byteLength + waste.byteLength);
        combined.set(remain);
        combined.set(waste, remain.byteLength);
        chunks.push(combined);
      } else {
        chunks.push(remain);
      }
      remain = new Uint8Array(0);
    } else {
      chunks.push(encodeFrame(CMD_WASTE, 0, new Uint8Array(size)));
    }
  }

  if (remain.byteLength > 0) chunks.push(remain);
  return chunks.length > 0 ? chunks : [payload];
}
