import { ChunkReader } from "../io/chunk_reader.js";
import { readSocksAddress } from "../protocol/socks-address.js";
import { proxyUdpOverTcp, UOT_MAGIC_ADDRESS } from "./uot.js";
import { isExpectedPipeClose, logUnexpectedDebug } from "./errors.js";

export async function proxyTcpStream(stream, options) {
  const logger = options.logger ?? console;
  const connectTcp = options.connectTcp;
  const tcpIdleTimeoutMs = normalizeTimeoutMs(options.tcpIdleTimeoutMs, 120_000);
  const halfCloseGraceMs = normalizeTimeoutMs(options.halfCloseGraceMs, 30_000);
  if (typeof connectTcp !== "function") {
    throw new Error("proxyTcpStream requires options.connectTcp");
  }

  let remote = null;
  let watchdog = null;
  let lastActivity = Date.now();
  const markActivity = () => {
    lastActivity = Date.now();
  };
  const streamReader = new ChunkReader(stream.readable);
  try {
    const destination = await readSocksAddress(streamReader);

    if (destination.host === UOT_MAGIC_ADDRESS) {
      await proxyUdpOverTcp(stream, streamReader, {
        logger,
        createUdpSocket: options.createUdpSocket,
        udpPolicy: options.udpPolicy,
      });
      return;
    }

    remote = await connectTcp(destination);
    await stream.handshakeSuccess();

    if (tcpIdleTimeoutMs > 0) {
      watchdog = setInterval(() => {
        if (Date.now() - lastActivity < tcpIdleTimeoutMs) return;
        try {
          stream.close();
        } catch {
          // ignore
        }
        try {
          remote?.close?.();
        } catch {
          // ignore
        }
      }, Math.min(Math.max(Math.floor(tcpIdleTimeoutMs / 2), 1_000), 30_000));
    }

    const upstream = pumpChunkReaderToWritable(streamReader, remote.writable, {
      onChunk: markActivity,
      onError: (error) => logUnexpectedDebug(logger, "client -> remote failed:", error),
    });
    const downstream = pumpReadableToAnyTlsStream(remote.readable, stream, {
      onChunk: markActivity,
      onError: (error) => logUnexpectedDebug(logger, "remote -> client failed:", error),
    });

    await waitForTcpProxyCompletion(upstream, downstream, halfCloseGraceMs);
  } catch (error) {
    logUnexpectedDebug(logger, "proxy stream failed:", error);
    await stream.handshakeFailure(error);
  } finally {
    if (watchdog) clearInterval(watchdog);
    try {
      await stream.close();
    } catch {
      // ignore
    }
    try {
      await remote?.close?.();
    } catch {
      // ignore
    }
  }
}

export async function pumpChunkReaderToWritable(reader, writable, options = {}) {
  const writer = writable.getWriter();
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk == null) break;
      options.onChunk?.(chunk);
      await writer.write(chunk);
    }
    await writer.close();
    return { ok: true };
  } catch (error) {
    if (!isExpectedPipeClose(error)) {
      options.onError?.(error);
    }
    try {
      await writer.abort(error);
    } catch {
      // ignore
    }
    return { ok: isExpectedPipeClose(error), error };
  } finally {
    try {
      writer.releaseLock();
    } catch {
      // ignore
    }
  }
}

export async function pumpReadableToAnyTlsStream(readable, stream, options = {}) {
  const reader = readable.getReader();
  try {
    while (true) {
      const result = await reader.read();
      if (result.done) break;
      options.onChunk?.(result.value);
      await stream.write(result.value);
    }
    return { ok: true };
  } catch (error) {
    if (!isExpectedPipeClose(error)) {
      options.onError?.(error);
    }
    return { ok: isExpectedPipeClose(error), error };
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
}

async function waitForTcpProxyCompletion(upstream, downstream, halfCloseGraceMs) {
  const upstreamDone = upstream.then((result) => ({ side: "upstream", result }));
  const downstreamDone = downstream.then((result) => ({ side: "downstream", result }));
  const first = await Promise.race([upstreamDone, downstreamDone]);

  if (first.side === "downstream") {
    return first.result;
  }

  if (halfCloseGraceMs <= 0) {
    return first.result;
  }

  return await Promise.race([
    downstream,
    new Promise((resolve) =>
      setTimeout(() => resolve({ ok: true, timedOut: true }), halfCloseGraceMs)
    ),
  ]);
}

function normalizeTimeoutMs(value, fallback) {
  if (value == null || value === "") return fallback;
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) return fallback;
  return number;
}
