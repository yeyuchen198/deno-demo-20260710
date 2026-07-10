export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/health") {
      return new Response("ok\n", { headers: { "content-type": "text/plain" } });
    }

    return new Response(
      [
        "This package implements a standard AnyTLS server for raw TCP/TLS runtimes such as Deno.",
        "Cloudflare Workers cannot accept inbound raw TCP/TLS streams, so a Worker cannot be a",
        "drop-in AnyTLS server for sing-box, mihomo, Shadowrocket, or v2rayN clients.",
        "",
        "Use src/deno_main.js on a TCP-capable host, or put a raw TCP/TLS-capable proxy in front",
        "of the Deno service.",
      ].join("\n"),
      {
        status: 501,
        headers: { "content-type": "text/plain; charset=utf-8" },
      },
    );
  },
};
