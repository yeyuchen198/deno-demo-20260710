import { PaddingFactory } from "../protocol/padding.js";
import { authenticateServerConnection } from "../session/auth.js";
import { AnyTlsServerSession } from "../session/server_session.js";
import { ChunkReader } from "../io/chunk_reader.js";
import { proxyTcpStream } from "./proxy.js";
import { createDenoUdpSocket, normalizeUdpPolicy } from "./uot.js";
import { generateSelfSignedCertificate } from "./self_signed_cert.js";

export async function startDenoAnyTlsServer(options) {
  if (typeof Deno === "undefined") {
    throw new Error("startDenoAnyTlsServer can only run in Deno");
  }

  const hostname = options.hostname ?? "0.0.0.0";
  const port = options.port ?? 8443;
  const logger = options.logger ?? console;
  const paddingFactory = options.paddingFactory ??
    new PaddingFactory(options.paddingScheme);
  const udpPolicy = normalizeUdpPolicy(options.udpPolicy);

  if (!options.password && !options.passwordHash) {
    throw new Error("AnyTLS server requires a password or passwordHash");
  }
  const tlsIdentity = options.cert && options.key
    ? { cert: options.cert, key: options.key }
    : await generateSelfSignedCertificate({
      commonName: options.selfSignedCommonName ?? "anytls.local",
    });
  if (!options.cert || !options.key) {
    logger.warn?.("No TLS cert/key provided; generated a temporary self-signed certificate.");
  }

  const listener = Deno.listenTls({
    hostname,
    port,
    cert: tlsIdentity.cert,
    key: tlsIdentity.key,
    alpnProtocols: options.alpnProtocols,
  });

  logger.info?.(`AnyTLS server listening on ${hostname}:${port}`);

  const closeController = new AbortController();
  const servePromise = acceptLoop(listener, {
    password: options.password,
    passwordHash: options.passwordHash,
    paddingFactory,
    logger,
    connectTcp: options.connectTcp ?? defaultDenoConnectTcp,
    createUdpSocket: options.createUdpSocket ?? createDenoUdpSocket,
    udpPolicy,
    signal: closeController.signal,
  });

  return {
    listener,
    closed: servePromise,
    close() {
      closeController.abort();
      try {
        listener.close();
      } catch {
        // ignore
      }
    },
  };
}

async function acceptLoop(listener, options) {
  while (!options.signal.aborted) {
    let conn;
    try {
      conn = await listener.accept();
    } catch (error) {
      if (options.signal.aborted) break;
      options.logger?.error?.("accept failed:", error);
      continue;
    }
    handleDenoTlsConn(conn, options).catch((error) => {
      options.logger?.debug?.("connection failed:", error?.message ?? error);
    });
  }
}

export async function handleDenoTlsConn(conn, options) {
  const reader = new ChunkReader(conn.readable);
  const authenticated = await authenticateServerConnection(
    reader,
    options.passwordHash ?? options.password,
  );

  if (!authenticated) {
    try {
      conn.close();
    } catch {
      // ignore
    }
    return;
  }

  const session = new AnyTlsServerSession(conn, {
    reader,
    paddingFactory: options.paddingFactory,
    logger: options.logger,
    onStream: (stream) =>
      proxyTcpStream(stream, {
        logger: options.logger,
        connectTcp: options.connectTcp,
        createUdpSocket: options.createUdpSocket,
        udpPolicy: options.udpPolicy,
        tcpIdleTimeoutMs: options.tcpIdleTimeoutMs,
        halfCloseGraceMs: options.halfCloseGraceMs,
      }),
  });
  await session.run();
}

async function defaultDenoConnectTcp(destination) {
  const conn = await Deno.connect({
    hostname: destination.host,
    port: destination.port,
    transport: "tcp",
  });
  try {
    conn.setNoDelay(true);
  } catch {
    // ignore
  }
  try {
    conn.setKeepAlive(true);
  } catch {
    // ignore
  }
  return conn;
}
