# RE-008 · #3926 · Accept loop of the consensus server (0x2afa140)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what does the async block at `node/src/consensus/server.rs` 238:48 do, and what source compiles to it?
- Claim status: observation for bytes, destinations, constants and unwind records; inference for names and source shape. No
  gate is requested.

## Findings

The #115 FDE 0x2afa140..0x2afae1e (3,294 bytes) is equal outside its 90 relocation fields (2,936 bytes raw equal), and equal
in full after S + A - P. Its unwind record and exception table are equal too.

It is one task that loops over a `tokio::select!` (242:25) of three listeners:

| Listener | What happens to a connection |
|---|---|
| `consensus external tx` | admitted as `external_tx` with the shared handles and an address (0x29f7780) |
| `consensus network` | IPv4 only. Dropped unless the peer is 127.0.0.1 or passes a check labelled `server_is_node_ip` (515:14). Then admitted as `consensus`, with the text `consensus msg {ip}` (0x29f7280) |
| `consensus rpc` | needs a permit of the pool `consensus_rpc`, made with the limits 32 and 4. With one it is served (GOT slot 0x64e7530). Without one it is logged as `Dropping tcp stream over concurrency limit` |

Source shape fixed by the match. Each row is a control in the verifier except the last two, which are trials:

| Change to the model | Effect |
|---|---|
| name and address not passed through temporaries before the handles | 3,296 bytes, handles copied first |
| the statistics passed after the handles | 3,299 bytes |
| the accepted value not copied once more before the call | 3,209 bytes |
| the log guard a temporary of the call, not of a `let` | 3,289 bytes, one landing pad less |
| the peer address alive while the permit is matched | 3,279 bytes, other stack slots |
| the refusal in niche order, not in declaration order | same size, other offsets |
| the context built in the crate of the loop | 3,294 bytes, but one drop function where #115 calls two (0x2ac1fb0, 0x5a56f00) |
| an `async fn` in place of the async block | arguments copied to a second set of fields |

The two drop functions of the same three handles show that the context of a consensus connection was compiled in another
unit and inlined at link time.

## Limits

- Only this function is compared. Callees are bound by address; most are stand-ins, and their bodies prove nothing here.
  This covers the poll of the `select!` (0x2cde180) and the accept futures: only their size and result are used.
- `moved` in [net/lib.rs](source/net/lib.rs) and `std::convert::identity` in [server/lib.rs](source/server/lib.rs) are one way to
  get these copies. The original expressions are not known.
- The meaning of 32 and 4 (in all, per address) is inferred from the type of the pool. The check behind `server_is_node_ip`
  is not read here. One captured `u32` is not used by this function. Names are inferred.
- `others` in the server crate is scaffolding: a second caller that keeps the stand-ins separate functions.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes about 40 seconds.

```bash
P=research/work-items/RE-008-node115-c3926-accept-loop
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands, and six
source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
