# RE-011 · #3922 · Timed permit selection

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice B, bx_f8vypmgd_agent-1. Can the permit selection inside the limiter's
lock scope be rebuilt including both timing measurements and cleanup?

## Evidence

- Change types: non-ui
- Proof of change: One previously unregistered FDE, ELF VA
  `0x2a353d0..0x2a35637` (exclusive end), 615 bytes. 515 raw equal,
  25 four-byte object relocations and zero other differences. No raw-equal
  body. All 72 bytes of the exception table at 0x251ab0 match.
- Runtime logs: [Offline checks](offline.log) and [raw differences,
  symbols, constants and exception bytes](records.json). Only harness tests
  executed. The node was read as an ELF file.
- Test results: Three Rust tests exercise offsets, pool and timeout pairing,
  release and the sampling gate. The verifier rejects a missing field and
  changed opcode. The variants reject a corrupted constant, truncated LSDA,
  split binding and a compiled change to the divisor.

## Observations

The existing [permit routing](../RE-011-evm-permit-routing-115/README.md)
and [lock scope records](../RE-001-node115-foundation-lock-scopes/records.json)
connect the limiter call at 0x2a04121 via 0x29cc120 to this payload. The
EVM-specific operation is the indirect call at 0x2a3549a through 0x64e22b0
to the [pool refresh and selection helper](../RE-011-node115-evm-rpc-identity-batch-2/README.md)
at 0x175d250. Only the wrapper earns credit here.

The wrapper loads the selector byte from the second argument at 0x2a353e1
before calling the clock. It locks the byte at +0, samples again, computes
elapsed seconds, then passes +8 and the saved selector to the helper. It
keeps the returned pointer and double across unlock and the third clock
read. The byte at +0x358 gates a draw with argument 50 after release.
Unwind paths release the lock or decrement the selected Arc. Both last-owner
paths call through 0x64e21f8.

## Rust model and limits

The timing code adapts the MIT [profiled mutex model](../RE-012-node115-profiled-peers-snapshot/README.md)
at 043bba2c2e. The profile padding models only the observed sampling offset.
Capturing the selector reference in the generic callback produced 614 bytes
and a late selector load. Reading the Boolean before timing the callback
and modeling the sampling offset reproduce the target. The two-crate
harness keeps the sampler, pool selector and Arc release across a crate
boundary. The selector only models unchanged pool counts. It does not
implement config reload or the RNG. The lock primitive and clock are shared
code. This window covers their use in EVM permit selection.

The 25 masks are unlinked PC32, PLT32 and GOTPCREL fields, all addend −4.
The verifier checks both directions of the 13-symbol map, six RELATIVE
bindings and the four constant pool values at their full 16/16/8/8 byte
widths, twice each. No placed operands or linked addresses enter the build.
Out-of-line bodies, full unwind integration, execution behavior and component
identity remain open. The acquisition poll at 0x2a04070 is separate.

## Offline replay

Base 043bba2c2e, Python 3, pyelftools 0.33, rustc 1.95.0, parking_lot 0.12.3.
Release uses ThinLTO, opt-level 3, 16 codegen units and overflow checks.

```sh
p=research/work-items/RE-011-i3922-permit-selection
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B "$p/variants.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2a353d0 --stop-address=0x2a35637 artifacts/node/115/hl-node
```
