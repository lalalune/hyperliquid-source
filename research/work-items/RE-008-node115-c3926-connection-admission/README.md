# RE-008 · #3926 · Consensus connection admission (0x29f7280, 0x29f7780)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the two functions that count an accepted consensus connection and start its task?
- Claim status: observation for bytes and destinations, inference for names and source shape. No gate is requested.

## Findings

Two whole #115 FDEs are equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x29f7280, consensus connection | 1,280 | 1,178 | 26 |
| 0x29f7780, external transaction connection | 1,166 | 1,080 | 22 |

- Both are instances of **one generic function**. Both pass the same `Location`, `node/src/consensus/server.rs`
  605:5, to `tokio::spawn`. They differ in what is captured (one has a name and a statistics handle more) and in the
  sender's element type.
- The count is kept per **address and local port**: the key is `(IpAddr, u16)`, and the port comes from the stream.
- A connection is refused when the count is at least 2, unless the address is exactly 127.0.0.1. Otherwise the count
  goes up by one, saturating, the lock is released and the task starts. This agrees with the earlier
  [static packet](../RE-001-node115-consensus-address-count-admission/README.md).
- A refusal drops the captures in the order counts, peer, context, sender, stream. That is the reverse of the order
  in which the model binds them.
- The loopback test must be opaque to rustc's MIR passes. Written in place, both bodies are 4 bytes short, because
  the refusal block comes later in the block order. A generic trait method, which is resolved only at
  monomorphisation, gives the exact bytes.

## Limits

- The trait method is one form that fits. Other forms that hide the test from MIR may fit too. With
  `-Zmir-enable-passes=-JumpThreading` an in-place test also gave the exact size and bytes for 0x29f7780; that trial
  is not part of the verifier.
- The map, `spawn`, and the drop bodies are stand-ins. Only their arguments and addresses are compared. Repeated
  calls only keep them too large to inline.
- The size of the task (0x3a8 and 0x398 bytes) and the place of its captures are modelled, not its body.
- `0x29eeed0`, the stream's drop, is not registered. Its identity rests on its place in these two functions.
- Unwind tables were not compared. The model is another file, so its own source location differs from #115's.
- Four codegen units for the library steer the split and are not a finding.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-connection-admission
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 2,446 one-bit corruptions and four source
edits that must not match. [Source](source/server.rs), [comparison](records.json), [unlinked bodies](rebuilt.hex).
