# deno-anytls

An AnyTLS server implementation for Deno, with protocol modules that can also be imported in Web Streams runtimes.

## Status

- Compatible server-side AnyTLS session framing for TCP proxy streams.
- Supports password authentication, `cmdSettings`, `cmdServerSettings`, `cmdUpdatePaddingScheme`, `cmdSYNACK`, `cmdFIN`, `cmdPSH`, `cmdWaste`, and heartbeat responses.
- Deno entrypoint accepts standard AnyTLS clients such as sing-box, mihomo, Shadowrocket, and v2rayN.
- UDP-over-TCP v2 is implemented for Deno through `Deno.listenDatagram`.
- UDP/443 QUIC is rejected by default to avoid video stalls caused by QUIC-over-TCP head-of-line blocking. Use `--udp-policy forward` if you really want to forward all UDP.
- Cloudflare Workers cannot run a drop-in standard AnyTLS server because Workers do not expose inbound raw TCP/TLS streams to user code.

## Run On Deno

You can start without specifying a certificate. The server will generate a temporary self-signed ECDSA certificate in memory:

```bash
deno task start -- --password "change-me" --host 0.0.0.0 --port 8443
```

UDP policy options:

```bash
# Default: reject UDP/443 QUIC and let browsers fall back to TCP HTTPS.
deno task start -- --password "change-me" --udp-policy reject-quic

# Forward all UDP through UoT v2.
deno task start -- --password "change-me" --udp-policy forward

# Reject all UDP proxy streams.
deno task start -- --password "change-me" --udp-policy reject
```

Long-running TCP streams are also guarded by an idle timeout. This helps browsers recover from video streams that stall without cleanly closing:

```bash
# Default: close an idle TCP proxy stream after 120 seconds.
deno task start -- --password "change-me" --tcp-idle-timeout 120

# Give a client half-close up to 30 seconds to receive a remaining response.
deno task start -- --password "change-me" --half-close-grace 30
```

To provide a persistent certificate and key, generate or bring your own PEM files. For local testing:

```bash
mkdir -p certs
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout certs/key.pem \
  -out certs/cert.pem \
  -days 365 \
  -subj "/CN=anytls.local"
```

Start the server:

```bash
deno task start -- --password "change-me" --cert certs/cert.pem --key certs/key.pem --host 0.0.0.0 --port 8443
```

Equivalent environment variables:

```bash
PASSWORD=change-me TLS_CERT=certs/cert.pem TLS_KEY=certs/key.pem PORT=8443 deno task start
```

The start task includes `--unstable-net` because Deno's UDP datagram API is still marked unstable.

Client URI example:

```text
anytls://change-me@example.com:8443/?insecure=1
```

Use a real certificate and normal certificate verification for production deployments whenever possible.

## Cloudflare Workers

`src/worker/index.js` is intentionally an informational Worker. Standard AnyTLS clients start with raw TLS followed by AnyTLS authentication bytes. Cloudflare Workers receive HTTP/WebSocket requests after Cloudflare terminates TLS, and the current Workers TCP sockets API is for outbound TCP connections. That means a Worker cannot be directly compatible with existing AnyTLS clients.

The reusable protocol modules are still Workers-compatible JavaScript, so they can be reused if Cloudflare adds inbound TCP support later or if you intentionally design a non-standard WebSocket transport.

## Development

The implementation is dependency-free. The smoke test runs with Node.js so it can be checked even on machines without Deno installed:

```bash
npm test
```

When Deno is installed:

```bash
deno task test
```

## Layout

- `src/protocol/`: AnyTLS frame, settings, padding, and SocksAddr helpers.
- `src/session/`: server-side AnyTLS session and stream state machine.
- `src/server/`: Deno TLS server and TCP proxy handling.
- `src/deno_main.js`: CLI entrypoint.
- `src/worker/index.js`: Cloudflare Workers limitation endpoint.
