# RE-004 #3908 · Decimal fallback caller placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `572e03b117fd1e41787b7f2e5fb08e672868310d`. All addresses are ELF VAs.
Packet only. The registration candidate is the existing l1-shared row
`node115-fp-l1-parse-decimal-43099f0` at the assets conversion interface.

## Question and observations

Can the separate assets wrapper predict the two zero loads and drop call in
`0x43099f0..0x4309be6`? The answer adds 12 raw matching bytes to the existing
502-byte window. The unlinked Rust object matches 466 bytes. The registered
RE-010-i3914-l1-shared-relocations-wave1 image matches 490. The independent
placement matches 502 with zero masks. No additional extent or gate credit.

* The FDE pairs decoded from .eh_frame agree with the index. The full caller
  decodes and all local jump targets start instructions. The two wrappers call
  the already matched 1,453-byte rust_decimal kernel at 0x5c43c60.
* The RE-008-node115-decimal-from-f64 object establishes the separate
  309-byte peer at 0x4303f20 with 293 matching fixed bytes. Its two RIP loads
  at 0x4303ff0 and 0x4303ffc read 8 then 4 bytes, eight bytes apart.
  Subtracting four from the first address gives 0x4553c0. All 16 bytes
  agree with the fresh ThinLTO constant definition. The peer call at
  0x430402c reaches the registered shared error drop at 0x42320d0.
* The fresh caller has two PC32 references to that single object symbol with
  addends 0 and 8. With the four-byte RIP bias these read symbol+4 and
  symbol+12. The Status drop is PLT32 with addend -4. The inferred common
  placement predicts fields +317, +328 and +375 respectively. A zero string
  search alone would be ambiguous.
* For the other six fields the verifier selects unique GOT slots by RELATIVE
  addends for the registered exact parser, float parser and allocator, uses
  the kernel entry directly and verifies the unwind PLT jump against JUMP_SLOT.
  Each field uses symbol or slot VA plus addend minus field VA. It compares
  immutable spans. No caller operands enter the prediction. The earlier
  registered image is read only after comparison. The addresses were known
  during investigation, so this is a reproducible disjoint witness test.
* offline.log records the raw object hex, all nine ELF relocations, FDE headers,
  disassembly, mismatch offsets and controls. Flipping the low bit of the peer
  drop displacement fails peer validation. Flipping the low bit separately in
  each newly resolved caller field fails full comparison.

## Interpretation and limits

The split loads supply the zero coefficient while the sign is handled
separately. The independent dependency-free src/node115-f64-decimal library
models binary64 decomposition, u128 coefficient arithmetic, rounding and
Decimal96 word layout. Its six tests cover signed zero, nonfinite inputs,
integer boundaries, arithmetic properties and retained caller/kernel fixtures.
The compiler identity here belongs to the existing RE-010 Rust text harness
with rust_decimal 1.36.0, serde users, jemalloc and a layout stand-in for
Status. It does not establish code identity for the u128 model, the stand-in
drop body, unwind tables or the full node. The peer remains a witness.
A separate next check would compare the caller's cleanup LSDA against Rust.

## Replay from repository root

Python 3.12.3. Tool versions are in offline.log. The verifier builds the locked
harness with cargo +1.95.0 build -q -j2 --offline --locked --release,
RUSTFLAGS="-C save-temps" and CARGO_TARGET_DIR under work/a09/build.
The release profile uses ThinLTO, opt-level 3 and overflow checks. Only
the independent crate tests execute. The node and harness are read as data.

```sh
p=research/work-items/RE-004-node115-part-assets-09-proof
mkdir -p work/a09
make doctor
make verify
# One-time pinned inputs if absent (initial offline build lacked autocfg 1.5.2)
cargo +1.95.0 fetch --target x86_64-unknown-linux-gnu --locked --manifest-path research/work-items/RE-010-node115-l1-shared-decimal-fallback-byte-match/harness/Cargo.toml
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-f64-decimal/Cargo.toml --target-dir work/a09/unit
python3 -B "$p/verify.py" >work/a09/replay
cmp "$p/offline.log" work/a09/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. make verify authenticated the target and verified imports,
then failed independently on a packet digest mismatch for
`src/node115-agent-erase-state/nonce.rs`. tests.log retains the test stdout
with the trailing blank line removed. Full suite and registration remain with
the reviewer.
