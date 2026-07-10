import assert from "node:assert/strict";
import {
  ChunkReader,
  CMD_SETTINGS,
  decodeHeader,
  encodeFrame,
  encodeSocksAddress,
  encodeUotAddress,
  encodeUtf8,
  generateSelfSignedCertificate,
  isUdpAllowed,
  md5Hex,
  normalizeUdpPolicy,
  PaddingFactory,
  parseSettings,
  readSocksAddress,
  readUotAddress,
  serializeSettings,
  sha256Utf8,
  toHex,
} from "../src/mod.js";

async function main() {
  assert.equal(md5Hex(encodeUtf8("")), "d41d8cd98f00b204e9800998ecf8427e");
  assert.equal(
    toHex(await sha256Utf8("password")),
    "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
  );

  const settingsBytes = serializeSettings({
    v: "2",
    client: "smoke",
    "padding-md5": "abc",
  });
  const settings = parseSettings(settingsBytes);
  assert.equal(settings.get("v"), "2");
  assert.equal(settings.get("client"), "smoke");

  const frame = encodeFrame(CMD_SETTINGS, 9, settingsBytes);
  const header = decodeHeader(frame.slice(0, 7));
  assert.equal(header.command, CMD_SETTINGS);
  assert.equal(header.streamId, 9);
  assert.equal(header.length, settingsBytes.byteLength);

  const addressBytes = encodeSocksAddress("example.com", 443);
  const readable = new ReadableStream({
    start(controller) {
      controller.enqueue(addressBytes);
      controller.close();
    },
  });
  const address = await readSocksAddress(new ChunkReader(readable));
  assert.deepEqual(address, { host: "example.com", port: 443, atyp: 3 });

  const padding = new PaddingFactory();
  assert.equal(padding.stop, 8);
  assert.match(padding.md5, /^[0-9a-f]{32}$/);

  const uotAddressBytes = encodeUotAddress("1.2.3.4", 53);
  const uotAddress = await readUotAddress(new ChunkReader(new ReadableStream({
    start(controller) {
      controller.enqueue(uotAddressBytes);
      controller.close();
    },
  })));
  assert.deepEqual(uotAddress, { host: "1.2.3.4", port: 53, atyp: 0 });

  const identity = await generateSelfSignedCertificate({ commonName: "test.local" });
  assert.match(identity.cert, /^-----BEGIN CERTIFICATE-----/);
  assert.match(identity.key, /^-----BEGIN PRIVATE KEY-----/);

  assert.equal(normalizeUdpPolicy(undefined), "reject-quic");
  assert.equal(isUdpAllowed({ host: "dns.example", port: 53 }, "reject-quic"), true);
  assert.equal(isUdpAllowed({ host: "youtube.example", port: 443 }, "reject-quic"), false);
  assert.equal(isUdpAllowed({ host: "youtube.example", port: 443 }, "forward"), true);
  assert.equal(isUdpAllowed({ host: "dns.example", port: 53 }, "reject"), false);

  console.log("core smoke tests passed");
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
