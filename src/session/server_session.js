import {
  CMD_ALERT,
  CMD_FIN,
  CMD_HEART_REQUEST,
  CMD_HEART_RESPONSE,
  CMD_PSH,
  CMD_SERVER_SETTINGS,
  CMD_SETTINGS,
  CMD_SYN,
  CMD_SYNACK,
  CMD_UPDATE_PADDING_SCHEME,
  CMD_WASTE,
  HEADER_SIZE,
  PROTOCOL_VERSION,
} from "../protocol/constants.js";
import { decodeHeader, encodeFrame } from "../protocol/frame.js";
import { getSettingsInt, parseSettings, serializeSettings } from "../protocol/settings.js";
import { encodeUtf8 } from "../utils/bytes.js";
import { ChunkReader } from "../io/chunk_reader.js";
import { AnyTlsStream } from "./anytls_stream.js";

export class AnyTlsServerSession {
  constructor(conn, options = {}) {
    this.conn = conn;
    this.paddingFactory = options.paddingFactory;
    this.onStream = options.onStream ?? (() => {});
    this.logger = options.logger ?? console;
    this.streams = new Map();
    this.reader = options.reader ?? new ChunkReader(conn.readable);
    this.writer = conn.writable.getWriter();
    this.writeChain = Promise.resolve();
    this.closed = false;
    this.receivedSettings = false;
    this.peerVersion = 1;
  }

  async run() {
    try {
      while (!this.closed) {
        const headerBytes = await this.reader.readExact(HEADER_SIZE);
        const header = decodeHeader(headerBytes);
        const payload = header.length > 0
          ? await this.reader.readExact(header.length)
          : new Uint8Array(0);
        await this.processFrame(header.command, header.streamId, payload);
      }
    } catch (error) {
      if (!this.closed && !isExpectedClose(error)) {
        this.logger?.debug?.("AnyTLS session closed:", error?.message ?? error);
      }
    } finally {
      await this.close();
    }
  }

  async processFrame(command, streamId, payload) {
    switch (command) {
      case CMD_WASTE:
        return;
      case CMD_SETTINGS:
        await this.handleSettings(payload);
        return;
      case CMD_SYN:
        await this.handleSyn(streamId);
        return;
      case CMD_PSH:
        this.streams.get(streamId)?.receiveData(payload);
        return;
      case CMD_FIN:
        await this.handleFin(streamId);
        return;
      case CMD_HEART_REQUEST:
        await this.sendControlFrame(CMD_HEART_RESPONSE, streamId);
        return;
      case CMD_HEART_RESPONSE:
        return;
      default:
        return;
    }
  }

  async handleSettings(payload) {
    if (this.receivedSettings) return;
    this.receivedSettings = true;

    const settings = parseSettings(payload);
    const clientPaddingMd5 = settings.get("padding-md5");
    if (
      this.paddingFactory &&
      clientPaddingMd5 &&
      clientPaddingMd5 !== this.paddingFactory.md5
    ) {
      await this.sendControlFrame(
        CMD_UPDATE_PADDING_SCHEME,
        0,
        this.paddingFactory.rawScheme,
      );
    }

    const version = getSettingsInt(settings, "v", 1);
    if (version >= 2) {
      this.peerVersion = Math.min(version, PROTOCOL_VERSION);
      await this.sendControlFrame(
        CMD_SERVER_SETTINGS,
        0,
        serializeSettings({ v: String(PROTOCOL_VERSION) }),
      );
    }
  }

  async handleSyn(streamId) {
    if (!this.receivedSettings) {
      await this.sendControlFrame(
        CMD_ALERT,
        0,
        encodeUtf8("client did not send its settings"),
      );
      await this.close();
      return;
    }

    if (this.streams.has(streamId)) return;
    const stream = new AnyTlsStream(streamId, this);
    this.streams.set(streamId, stream);
    queueMicrotask(async () => {
      try {
        await this.onStream(stream, this);
      } catch (error) {
        this.logger?.error?.("AnyTLS stream handler failed:", error);
        await stream.handshakeFailure(error);
        await stream.close();
      }
    });
  }

  async handleFin(streamId) {
    const stream = this.streams.get(streamId);
    this.streams.delete(streamId);
    stream?.closeLocally();
  }

  async sendDataFrame(streamId, data) {
    await this.sendControlFrame(CMD_PSH, streamId, data);
  }

  async closeStream(streamId, notifyPeer = true) {
    const stream = this.streams.get(streamId);
    this.streams.delete(streamId);
    if (notifyPeer && !this.closed) {
      await this.sendControlFrame(CMD_FIN, streamId);
    }
    stream?.closeLocally();
  }

  async reportHandshakeSuccess(streamId) {
    if (this.peerVersion >= 2) {
      await this.sendControlFrame(CMD_SYNACK, streamId);
    }
  }

  async reportHandshakeFailure(streamId, error) {
    if (this.peerVersion >= 2) {
      await this.sendControlFrame(
        CMD_SYNACK,
        streamId,
        encodeUtf8(error?.message ?? String(error)),
      );
    }
  }

  async sendControlFrame(command, streamId, data = new Uint8Array(0)) {
    const frame = encodeFrame(command, streamId, data);
    await this.writeRaw(frame);
  }

  async writeRaw(bytes) {
    if (this.closed) {
      throw new Error("AnyTLS session is closed");
    }

    this.writeChain = this.writeChain.then(async () => {
      await this.writer.write(bytes);
    });
    return await this.writeChain;
  }

  async close() {
    if (this.closed) return;
    this.closed = true;

    for (const stream of this.streams.values()) {
      stream.closeLocally();
    }
    this.streams.clear();

    try {
      await this.writer.close();
    } catch {
      try {
        this.writer.releaseLock();
      } catch {
        // ignore
      }
    }
    try {
      await this.conn.close?.();
    } catch {
      // ignore
    }
  }
}

function isExpectedClose(error) {
  const message = error?.message ?? "";
  return message.includes("EOF") || message.includes("closed") || message.includes("reset");
}
