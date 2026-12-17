# RE-004 / Issue #3908 — signed perpetual names and amounts

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `03277004f0a6849323ff9bb44abe6c78e3a66f72`. This extends the MIT
[partial model](../RE-004-node115-token-amount-fold/README.md) at `5779114be2`.
The question was whether a Rust collection could recover the register allocation
and reproduce the caller that consumes its length on success or unwind.

## Static findings

All intervals below are ELF VAs from decoded .eh_frame FDEs. For .text,
subtract 0x1000 for file offsets. The collector passes its iterator and
stack-local length guard to the fold at 0x3d6ee89. On unwind it calls the
output vector destructor at 0x3d6eec4. The fold writes the completed count
at 0x37bf7e0 and on the landing path at 0x37bf820.

| Range | Function | Raw equal | Outside relocations | Registry |
|---|---|---:|---:|---|
| 0x37bf640..0x37bf82b | Name and signed amount fold | 465/491 | 463/463 | assets |
| 0x3d6edd0..0x3d6eed1 | Vec collector calling that fold | 234/257 | 233/233 | assets |
| 0x3d963b0..0x3d96428 | Generic drop glue | 112/120 | 112/112 | uncredited helper |

The 24-byte row supplies the asset at +0 and signed amount at +8. The quotient
by 10,000 must equal the metadata word at +80. The remainder selects a 32-byte
record (name at +0, decimal byte at +29). On a hit, the name is cloned even
for zero. A missing entry with zero produces an empty name and positive zero.
Otherwise a miss reaches Option::unwrap_failed. The nonzero conversion uses
signed cvtsi2sd then divsd. The compiled DECIMAL_DIVISORS static equals all
2,048 bytes at 0x7c8b68, including the full u8 index range.

## Implementation and limits

The integrated module `src/node115-assets/src/perp_amounts.rs` uses the existing
PDI split and quantity table. The prior build yielded 453/491 raw, with 12
non-relocation differences. Matching the lookup before cloning, then creating
the empty name before testing a missing row's amount, puts the record offset
in r12 and the clone pointer in r15. ThinLTO removes the repeated checked
lookup on the error path. Source spelling, opaque fields, Cell and the
interpretation as signed sizes are inferences. The actual row's final word
is unread. No captured code was executed.

The two registered functions have distinct object symbols. No copies or
twins were credited. `bodies.bin` contains unmodified post-ThinLTO function
sections. `records.json` retains exact difference offsets, symbol references,
and all 4-byte PC32, PLT32 and GOTPCREL fields in object order. The verifier
checks each target displacement independently, resolves dynamic relocations
and checks the collector's object references against the exact fold and
drop symbols. No address was inserted into compiler output.

- GOT 0x64df480 and 0x64df4a0 resolve to 0x6355830 and 0x635de30. The
  [allocator config](../RE-002-node115-jemalloc-config-controls/README.md)
  supports enabling stats and profiling. Without stats the malloc model was
  178 bytes versus 194. Stats alone left sdallocx at 152 versus 165.
  With both features, helper lengths agree. TLS offsets, table references
  and slow-path branches remain link-dependent.
- GOT 0x64df508 imports memcpy. PLT 0x63f0a50 uses 0x64ee178 for _Unwind_Resume.
  GOT 0x64df498 and 0x64df830 resolve to 0x141e264 (allocation error)
  and 0x1680c10 (Option unwrap, string at 0x46e992).
- **Data difference** — the panic Location at 0x64768a8 names
  `l1/src/perp_meta.rs:163:38`. The compiled Location names the reconstruction
  at `perp_amounts.rs:92:48`. Both are recorded. No literal equality is
  claimed for that diagnostic. These are relocation-qualified code windows.
  Linked helper bytes, transitive targets, LSDA contents and whole-component
  identity remain open. No vtable references occur here. No gate change.
  Next, identify the producer of the 24-byte rows to constrain the opaque field.

## Evidence

The RR-03 pre-push check rejected registry sources in the initial lockfiles.
The harness pins those exact versions to existing repository vendor directories.
Regeneration used an empty Cargo home, the original target digest and no network.

- Change types: non-ui
- Test results: see [offline.log](offline.log). Linux x86-64, Python 3 with
  pyelftools 0.33 for rebuilds, rustc 1.95.0 (59807616e 2026-04-14), edition
  2021 harness, opt-level 3, overflow checks, ThinLTO, 256 library codegen units,
  tikv-jemallocator 0.6.0. The harness imports the product modules by path.
- Proof of change: rebuild from the repository root with the commands below.
  The script uses a fresh Cargo target directory, locked offline dependencies
  and RUSTFLAGS="-C save-temps". It checks body bytes and records together.
- Runtime logs: [offline comparison and controls](offline.log). Only the
  independent source tests execute. No UI, hardware or performance claims.

```sh
p=research/work-items/RE-004-i3908-a-perp-amounts
python3 "$p/verify.py" --rebuild
cargo +1.95.0 test --offline --locked --manifest-path src/node115-assets/Cargo.toml
python3 -m unittest discover -s tests -p test_assets_a_perp_amounts_115.py -v
python3 tools/byte_window_overlaps.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
