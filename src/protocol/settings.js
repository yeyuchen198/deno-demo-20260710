import { decodeUtf8, encodeUtf8 } from "../utils/bytes.js";

export function parseSettings(bytes) {
  const map = new Map();
  const text = decodeUtf8(bytes);
  for (const line of text.split("\n")) {
    if (line.length === 0) continue;
    const index = line.indexOf("=");
    if (index < 0) continue;
    map.set(line.slice(0, index), line.slice(index + 1));
  }
  return map;
}

export function serializeSettings(entries) {
  const lines = [];
  for (const [key, value] of Object.entries(entries)) {
    lines.push(`${key}=${value}`);
  }
  return encodeUtf8(lines.join("\n"));
}

export function getSettingsInt(settings, key, fallback = 0) {
  const value = settings.get(key);
  if (value == null) return fallback;
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) ? n : fallback;
}
