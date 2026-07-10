import assert from "node:assert/strict";
import crypto from "node:crypto";
import tls from "node:tls";

const [host = "127.0.0.1", portRaw = "18443", password = "integration-password"] =
  process.argv.slice(2);
const port = Number.parseInt(portRaw, 10);

const CMD_SYN = 1;
const CMD_PSH = 2;
const CMD_SETTINGS = 4;
const CMD_UPDATE_PADDING_SCHEME = 6;
const CMD_SYNACK = 7;
const CMD_SERVER_SETTINGS = 10;

function frame(command, streamId, payload = Buffer.alloc(0)) {
  const header = Buffer.alloc(7);
  header.writeUInt8(command, 0);
  header.writeUInt32BE(streamId, 1);
  header.writeUInt16BE(payload.length, 5);
  return Buffer.concat([header, payload]);
}

function socksAddress(hostname, destinationPort) {
  let prefix;
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(hostname)) {
    prefix = Buffer.from([0x01, ...hostname.split(".").map((part) => Number.parseInt(part, 10))]);
  } else {
    const domain = Buffer.from(hostname);
    prefix = Buffer.concat([Buffer.from([0x03, domain.length]), domain]);
  }
  const portBytes = Buffer.alloc(2);
  portBytes.writeUInt16BE(destinationPort, 0);
  return Buffer.concat([prefix, portBytes]);
}

async function runClient() {
  const socket = tls.connect({
    host,
    port,
    servername: "anytls.local",
    rejectUnauthorized: false,
  });

  await new Promise((resolve, reject) => {
    socket.once("secureConnect", resolve);
    socket.once("error", reject);
  });

  const passwordHash = crypto.createHash("sha256").update(password).digest();
  const auth = Buffer.concat([passwordHash, Buffer.from([0, 0])]);
  const settings = Buffer.from("v=2\nclient=integration-uot-test\npadding-md5=00000000000000000000000000000000");
  const anytlsTarget = socksAddress("sp.v2.udp-over-tcp.arpa", 0);
  const uotRequest = Buffer.concat([
    Buffer.from([1]),
    socksAddress("1.1.1.1", 443),
  ]);

  socket.write(Buffer.concat([
    auth,
    frame(CMD_SETTINGS, 0, settings),
    frame(CMD_SYN, 1),
    frame(CMD_PSH, 1, Buffer.concat([anytlsTarget, uotRequest])),
  ]));

  let buffer = Buffer.alloc(0);
  let sawServerSettings = false;
  let sawPaddingUpdate = false;
  let synAckError = "";

  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("UoT policy client timed out")), 5000);

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 7) {
        const command = buffer.readUInt8(0);
        const streamId = buffer.readUInt32BE(1);
        const length = buffer.readUInt16BE(5);
        if (buffer.length < 7 + length) break;
        const data = buffer.slice(7, 7 + length);
        buffer = buffer.slice(7 + length);

        if (command === CMD_UPDATE_PADDING_SCHEME) sawPaddingUpdate = true;
        if (command === CMD_SERVER_SETTINGS) sawServerSettings = data.toString().includes("v=2");
        if (command === CMD_SYNACK && streamId === 1 && data.length > 0) {
          synAckError = data.toString();
          clearTimeout(timeout);
          resolve();
        }
      }
    });
    socket.on("error", reject);
  });

  assert.equal(sawServerSettings, true);
  assert.equal(sawPaddingUpdate, true);
  assert.match(synAckError, /UDP\/443 QUIC is disabled/);
  socket.end();
  console.log("integration UoT reject-quic policy test passed");
}

runClient().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
