# RE-008: std mpsc Receiver drop instantiated by blst (1 window, 30 B)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The ELF is read, never executed; the harness is built, never run.

## Result

0x161b4b0..0x161b4ce (30 B) is `<std::sync::mpmc::Receiver<T> as Drop>::drop` as instantiated by
blst 0.3.17 (its multi-scalar multiplication creates `std::sync::mpsc::sync_channel` in
`src/pippenger.rs`). A rustc 1.95.0 build of `harness/` (blst =0.3.17 from crates.io, thin #O,
opt-level 3, codegen-units 16, jemalloc) emits a 30-byte function whose 18 non-relocation bytes all
equal #115. Its three relocation fields are tail jumps on the channel flavor tag; each decodes in #115 to a
`std::sync::mpmc::counter::Receiver::release` of the same size as the harness callee:

| flavor tag | #115 destination | harness callee size |
|---|---|---|
| 0 (array) | 0x1619880 (383 B, registered) | 383 B |
| 1 (list) | 0x1619700 (130 B, registered) | 130 B |
| 2 (zero) | 0x1619790 (230 B, registered) | 230 B |

Registered under component foundation, dependency rust-std (shard dep-rust-std.json), like the
neighbouring `<mpmc::Sender<T> as Drop>::drop` window 0x161b420. Owner evidence: the function-owner
table (RE-001-node115-function-owners) gives lead crate:blst by rule callers-dependency; its two callers are
0x1616e90 and 0x1618070, registered as the blst p1/p2 affine multi-scalar mult functions.

## Observations (offline.log)

- `verify.py --build` rebuilds the harness and reproduces `bodies.bin`.
- `verify.py --controls`: removing the two `mult` calls leaves no matching function (the window is lost).
- The body does not depend on T (the releases are out of line), so this proves the shape and callees,
  not the element type; T is whatever blst sends over the channel.

## Method

`bodies.bin` holds the harness body with relocation fields zeroed; no #115 bytes are copied into it.
Relocation destinations were decoded from #115 and checked against the harness callees (sizes and
function starts), not filled into the body.

## Reproduce

    python3 -B research/work-items/RE-008-node115-blst-mpsc-receiver-drop/verify.py            # committed bodies vs #115
    python3 -B research/work-items/RE-008-node115-blst-mpsc-receiver-drop/verify.py --build    # needs crates.io (blst 0.3.17) or a filled cargo cache
    python3 -B research/work-items/RE-008-node115-blst-mpsc-receiver-drop/verify.py --controls
