import { startDenoAnyTlsServer } from "./server/deno_server.js";

function parseArgs(args) {
  const out = {};
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (!arg.startsWith("--")) continue;
    const key = arg.slice(2);
    const next = args[i + 1];
    if (next && !next.startsWith("--")) {
      out[key] = next;
      i++;
    } else {
      out[key] = "true";
    }
  }
  return out;
}

async function readTextFile(path) {
  if (!path) return undefined;
  return await Deno.readTextFile(path);
}

if (import.meta.main) {
  const args = parseArgs(Deno.args);
  const password = args.password ?? Deno.env.get("PASSWORD");
  const certPath = args.cert ?? Deno.env.get("TLS_CERT");
  const keyPath = args.key ?? Deno.env.get("TLS_KEY");
  const hostname = args.host ?? Deno.env.get("HOST") ?? "0.0.0.0";
  const port = Number.parseInt(args.port ?? Deno.env.get("PORT") ?? "8443", 10);
  const udpPolicy = args["udp-policy"] ?? Deno.env.get("UDP_POLICY") ?? "reject-quic";
  const tcpIdleTimeoutMs = secondsToMs(args["tcp-idle-timeout"] ?? Deno.env.get("TCP_IDLE_TIMEOUT") ?? "120");
  const halfCloseGraceMs = secondsToMs(args["half-close-grace"] ?? Deno.env.get("HALF_CLOSE_GRACE") ?? "30");

  if (!password) {
    console.error("Missing password. Set PASSWORD or pass --password.");
    Deno.exit(2);
  }
  const server = await startDenoAnyTlsServer({
    hostname,
    port,
    password,
    cert: await readTextFile(certPath),
    key: await readTextFile(keyPath),
    udpPolicy,
    tcpIdleTimeoutMs,
    halfCloseGraceMs,
    logger: console,
  });

  const shutdown = () => {
    console.info("Shutting down AnyTLS server...");
    server.close();
  };
  addEventListener("unload", shutdown);
  await server.closed;
}

function secondsToMs(value) {
  const seconds = Number(value);
  if (!Number.isFinite(seconds) || seconds < 0) return undefined;
  return Math.floor(seconds * 1000);
}
