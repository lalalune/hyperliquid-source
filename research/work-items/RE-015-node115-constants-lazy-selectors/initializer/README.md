# RE-015 • Issue #3909 • Process home and the missing-name callback

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2a9190faf. The scope is the process initializer in src/global-constants,
using the [parent probe](../probe/) and the previously matched
[CGU](../../RE-015-i3909-cgu-reloc-placements/). No captured code was run.

## Evidence and interpretation

0x1778608 and 0x1778621 call home_dir and the directory resolver.
At 0x1778698 the caller passes the code path pointer and length in
RDI and RSI to the reader. Both [missing-field paths](../../RE-015-node115-constants-json-default-order/)
reach 0x1773fd0. Its call at 0x1773fde goes to 0x1772fa0, which
calls the same home and directory functions again at 0x1772faf and
0x1772fca before formatting the path. The verifier checks the eight
indirect calls, their RIP-relative slots and RELATIVE addends.

StaticConfig::load now defers the second directory lookup until the
missing-field callback. The explicit load_from_home helper continues
to isolate callers from process HOME. The Rust regression uses a child
of the newly built test executable with synthetic HOME. Missing files,
malformed JSON and explicit names skip the callback. An empty object
can create hl and panic when the file is absent. Adding a name and then
a preferred cham directory changes the result on subsequent reads.
An explicit directory gives a third value for the same input.

## Offline comparison

| Integrated function | #115 FDE start | Unlinked bytes | Fields |
| --- | --- | ---: | ---: |
| aws_name_path | 0x1772fa0 | 201 | 10 |
| read_aws_name_fallback | 0x1773fd0 | 302 | 18 |
| directory creation panic | 0x1778270 | 103 | 8 |
| home_dir | 0x17782e0 | 253 | 8 |
| StaticConfig::load | 0x17785f0 | 383 | 16 |

All 1,242 [compiler bytes](source.bin) match the previous unlinked
body hashes. All 60 (offset, kind, addend) triples agree. Replaying
the earlier harness destinations gives the exact target code without
masks. Each +8 destination shift and each changed addend fails.
The [records](records.json) include five exact linked FDEs, CIE
checks and 152 LSDA bytes. The parent selectors still match.

The replay checks body shape. It does not derive new data bindings
for the integrated build. In particular panic source coordinates
differ and this comparison does not certify the vtable methods.
The integrated directory resolver emits 427 bytes against 421 and
the handwritten JSON reader emits 486 against 429. These gaps are
retained. All five windows were previously registered via the separate
harness. No new window, denominator or gate credit.

Use the parent probe's pinned edition 2021 release profile, rustc
1.95.0 (59807616e), ThinLTO, opt-level 3, checked overflow and
tikv-jemallocator 0.6.0 with the local Cargo cache, Python 3.12
and Capstone 5.0.7. Run from the repository root.

```sh
p=research/work-items/RE-015-node115-constants-lazy-selectors/initializer
CARGO_BUILD_JOBS=8 python3 -B "$p/verify.py"
python3 -B -m unittest -v tests.test_constants_process_initializer_115
cargo +1.95.0 test --offline --locked --manifest-path src/global-constants/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
