import assert from "node:assert/strict";
import crypto from "node:crypto";
import net from "node:net";
import tls from "node:tls";

const [host = "127.0.0.1", portRaw = "18443", password = "integration-password", echoPortRaw = "19080"] =
  process.argv.slice(2);
const port = Number.parseInt(portRaw, 10);
const echoPort = Number.parseInt(echoPortRaw, 10);

const CMD_WASTE = 0;
const CMD_SYN = 1;
const CMD_PSH = 2;
const CMD_FIN = 3;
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
  const header = Buffer.from([0x01, ...hostname.split(".").map((part) => Number.parseInt(part, 10))]);
  const portBytes = Buffer.alloc(2);
  portBytes.writeUInt16BE(destinationPort, 0);
  return Buffer.concat([header, portBytes]);
}

function wait(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function startEchoServer() {
  const server = net.createServer((socket) => {
    socket.on("data", (chunk) => socket.write(chunk));
  });
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(echoPort, "127.0.0.1", resolve);
  });
  return server;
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
  const settings = Buffer.from("v=2\nclient=integration-test\npadding-md5=00000000000000000000000000000000");
  const payload = Buffer.from("hello-through-anytls");
  const destination = Buffer.concat([socksAddress("127.0.0.1", echoPort), payload]);

  socket.write(Buffer.concat([
    auth,
    frame(CMD_SETTINGS, 0, settings),
    frame(CMD_SYN, 1),
    frame(CMD_PSH, 1, destination),
  ]));

  let buffer = Buffer.alloc(0);
  let sawServerSettings = false;
  let sawSynAck = false;
  let sawPaddingUpdate = false;
  let echoed = Buffer.alloc(0);

  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error("integration client timed out")), 5000);

    socket.on("data", (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 7) {
        const command = buffer.readUInt8(0);
        const streamId = buffer.readUInt32BE(1);
        const length = buffer.readUInt16BE(5);
        if (buffer.length < 7 + length) break;
        const data = buffer.slice(7, 7 + length);
        buffer = buffer.slice(7 + length);

        if (command === CMD_WASTE) continue;
        if (command === CMD_UPDATE_PADDING_SCHEME) sawPaddingUpdate = true;
        if (command === CMD_SERVER_SETTINGS) sawServerSettings = data.toString().includes("v=2");
        if (command === CMD_SYNACK && streamId === 1) sawSynAck = data.length === 0;
        if (command === CMD_PSH && streamId === 1) {
          echoed = Buffer.concat([echoed, data]);
          if (echoed.includes(payload)) {
            clearTimeout(timeout);
            resolve();
          }
        }
      }
    });
    socket.on("error", reject);
    socket.on("close", () => reject(new Error("TLS socket closed before echo")));
  });

  assert.equal(sawServerSettings, true);
  assert.equal(sawPaddingUpdate, true);
  assert.equal(sawSynAck, true);
  assert.equal(echoed.toString(), payload.toString());

  socket.write(frame(CMD_FIN, 1));
  socket.end();
  await wait(50);
}

const echoServer = await startEchoServer();
try {
  await runClient();
  console.log("integration AnyTLS TCP proxy test passed");
} finally {
  await new Promise((resolve) => echoServer.close(resolve));
}
