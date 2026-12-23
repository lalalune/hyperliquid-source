# RE-012 #11360: the HTTPS request of #115, and a client that sends it over loopback

- Component ID: `node`, outgoing HTTP client (`base/src/http_client.rs`) and its `hyper-fork` address override.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Question: which bytes, limits and TLS settings does the client use, and when does it use an address override?
- Claim status: the TSV files come from interpreting the target bytes. Names of functions are inferences. What rests
  on the public hyper 0.14 design instead is listed under "Not measured".
- Scope: checklist item 6 of #11360. No #115 process ran. The Rust client only talked to servers in its own tests on
  127.0.0.1, with certificates made for each run.

## Findings

**The override is never set.** Three functions build a client ([sites.tsv](sites.tsv)): `0x15a02d0` for the exchange
sender and the EVM RPC forwarder, and `0x15a6680` and `0x158cdc0` for Slack alerts. They are the only direct callers
of the TLS builder `0x475c2e0` and of `Builder::build` `0x15c86f0`, and no pointer to either exists. Each writes 0 to
the tag of `url_to_socket_addr`. The code that applies an override is there
([hyper-fork packet](../RE-002-i3929-hyper-fork-patch-emulation/README.md)), but these clients leave it unused.

**Order.** The connector `0x17457f0` resolves the name (`0x2e86b00`), then turns the URI into text and calls
`ConnectingTcp::new` `0x2e7c100` (at `0x1745f38`), which looks for an override. So an override does not help when the
lookup fails.

**The two override texts** ([override_texts.tsv](override_texts.tsv)). The notice is
`hyper-fork only trying {address} on {url}`. The panic for two matching patterns prints the first pattern as an
`Option`, then the second, then the whole map. `src/hyper-fork` had the notice in the other order, and the URL in the
panic in place of the map. Both are corrected. The format functions give the order: `0x16883c0` prints a socket
address, `0x1598e40` and `0x2e97b10` a string, and `0x2e7ed70` and `0x2e7ec10` write `Some` or `None`.

**Settings of `0x15a02d0`** ([client.tsv](client.tsv)): 10 s limit, 300 ms before the other address family is tried,
no connect limit, plain `http` allowed, SNI on, certificate and host name checked, TLS 1.0 as the lowest version. Our
`tls_client.rs` asked for TLS 1.2. It now keeps the native-tls range like #115. At OpenSSL's default security level
this makes no difference, because that level refuses the older versions itself.

**The request** ([requests.tsv](requests.tsv)). The send future `0x2ae7fd0` posts to `{base}exchange`:

```
POST /exchange HTTP/1.1
content-type: application/json
host: api.hyperliquid.xyz
content-length: 7
```

**The reply** ([flows.tsv](flows.tsv)). The head has 10 s and the body another 10 s. The status is never used: 302 and
500 give the same result as 200. The body becomes text with invalid UTF-8 replaced. Every failure is a panic at
`node/src/hl_node.rs:355:85`. A limit that runs out gives
`lu::timeout http_send_request_raw:https://api.hyperliquid.xyz: deadline has elapsed`, or `http_read_body:` for the
body.

## The Rust client

`src/hl-node/src/http_client.rs` sends these bytes with these limits and applies an override in the same order. The
`hyper-fork` crate decides about overrides. The rest of hyper is not in the repository, so the client is written over
tokio and the existing native-tls connector.

It differs from #115 on purpose in two ways. It refuses every address that is not loopback, also one from an override.
It never asks a DNS server: only `localhost` and IP literals resolve, unless the caller passes a resolver.

Nothing in `hl-node` calls the client yet. `send-signed-action` still stops before sending, because the JSON writer
of the signed request (`0x2d3dd50`) is not reconstructed.

## What was checked

`native.py` interprets 46 functions ([functions.tsv](functions.tsv)): the constructor, the send future with its URI
and header code, and the hyper head encoder `0x2e7a850`. Memory, time, TLS, the JSON writer, the URL parser and the
hyper dispatch are scripted; `SCRIPTED` lists them. The interpreter has no FS segment, so the two reads of tokio's
task budget (`0x2ae947e`, `0x2ae9052`) are replaced by its "destroyed" state.

- 9 requests: three chains, bodies of 0 to 1,000 bytes, and non-ASCII text. The Rust bytes are equal in all 9.
- 9 flows: success after waits, three statuses, invalid UTF-8, and an error and a timeout in each phase.
- 5 byte patches each change the results ([controls.json](controls.json)).
- 9 Rust tests against real TLS and TCP servers on 127.0.0.1: an override that sends `api.hyperliquid.xyz` to a local
  server with the right SNI, a failed lookup, a wrong name, an unknown root, two matching patterns, 24 replies
  (length, chunks, close, malformed), both limits, and the second address family.

## Not measured

- `head()` in `native.py` adds the `host` header and passes the path. In #115 the hyper client does this between the
  send future and the encoder. That code was not run here. The path form is covered by the
  [URI packet](../RE-002-node115-hyper-client-uri-forms/README.md).
- An empty body has no `content-length` if hyper passes it on as "no body". #115 always sends JSON, so this case does
  not occur there.
- The response parser and its limits (100 headers, 417,792 bytes) follow the public behaviour of hyper 0.14.
  `verify.py` checks that its 22 error texts exist in #115, not when each one is used.
- The override test uses the URL without its path. This follows from hyper's pool key and was not run in #115.

Missing sources, none downloaded: hyper 0.14.16 (the base of `hyper-fork`), hyper-tls 0.5.0 and http 0.2.12.

## Reproduce

```sh
p=research/work-items/RE-012-i11360-https-client
python3 -B $p/verify.py --self-test
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test http_client --test tls_client
cargo +1.95.0 test --offline --locked --manifest-path src/hyper-fork/Cargo.toml
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output.

## Next

The JSON writer `0x2d3dd50` of the signed request. With it `send-signed-action` for the `Local` chain could post to a
server on `localhost:3001`. A live #115 peer (item 7) needs authorization for public networking.
