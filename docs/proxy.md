# HTTP CONNECT proxy

```sh
opensabba --connect --address nas.example --username USER \
  --proxy-address proxy.example --proxy-port 3128 \
  --proxy-username PROXY_USER
```

`--proxy-address` and `--proxy-port` must be given together. With `--proxy-username`, the proxy password is prompted for without echo unless `--proxy-password` is given; quiet mode requires `--proxy-password`. `--reload` changes these settings on an existing connection: an empty `--proxy-address` removes the proxy and an empty `--proxy-username` removes saved proxy credentials.

Credentials are sent with Basic authorization, only to the configured proxy. The proxy leg is plaintext: Base64 does not encrypt credentials. NAS TLS remains end to end inside the tunnel. HTTPS transport to the proxy is not implemented.

Credentials exclude control characters and are bounded to 4096 bytes; Basic usernames exclude colons. Basic non-ASCII charset negotiation is not implemented.

The proxy password is saved unencrypted in the private 0600 session for unattended use. Status/errors/exports omit it. Logout removes the session; later login without proxy authentication does not retain old secrets. Failure preserves prior settings and never bypasses the proxy directly.

CONNECT parsing bounds headers/responses, validates framing and preserves tunnel bytes. All later connections use saved policy and [transport](transport.md) cancellation/deadline rules.
