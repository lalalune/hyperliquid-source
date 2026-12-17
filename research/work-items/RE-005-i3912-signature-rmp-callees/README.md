# RE-005 · #3912 · Two MessagePack signature writers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are ELF virtual addresses. The question is whether the two
withdrawn signature writers can each be reconstructed independently, including
their distinct call destinations and their behavior on a short output buffer.

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) for the files in this packet and the two tests below on base `2f9f4f16a80ebc70573deef061a97b4c37dd88d4`. The Rust and Python checks below passed on Linux x86-64. Scope is these functions and the public envelope test.
- Proof of change: [The earlier build](../RE-005-i3912-multisig-rmp-serializers/README.md) used one symbol for three functions. Commit `f934455ec0` withdrew two because the [callee audit](../RE-005-node115-reuse-callee-audit/README.md) found size differences. This packet retains the withdrawal. The two new candidates use distinct source implementations, compiled symbols, link outputs and proof records. Neither is assigned to any other target.
- Runtime logs: [Raw linked comparisons](comparison.json), [success cases](vectors.tsv) and [growth/error traces](growth.tsv). The node is read only by the offline x86-64 interpreter. Only reconstructed Rust ran natively. All inputs are synthetic.

## Observations

The independently linked Rust functions and the two complete target FDEs are
389 bytes each. Each Rust symbol has the same length as its own FDE.
The collection build derives Serialize on Signature and wraps a Vec in
UnvalidatedCollection. The sequence build implements SerializeStruct manually
and passes a borrowed slice. Both use the existing locked sv1 dependencies.
Repeated links of each build yielded identical executables on this host.

| Target interval (end exclusive) | Parent FDE start | First / loop call site | Raw equal | Outside linker fields |
| --- | --- | --- | ---: | ---: |
| `0x46e1500..0x46e1685` | `0x419f340` | `0x419f430` / `0x419f469` | 356/389 | 345/345 |
| `0x53d7120..0x53d72a5` | `0x527bc60` | `0x527bd28` / `0x527bd59` | 357/389 | 345/345 |

[collection.hex](collection.hex) and [sequence.hex](sequence.hex) contain unmodified
linked Rust instructions. Only four-byte PC32 operands at offsets 127, 196 and 258
and four-byte PLT32 operands at offsets 52, 102, 140, 166, 209, 232, 271 and 293
are excluded from the qualified comparisons. The compiler records come from
`.rela.text`, including section-relative addends. Both sides resolve each
literal to the corresponding one-byte key in `.rodata` and each call to a full
FDE. Offsets and hashes for all differences and callees are in the report.

| Role | Collection target | Rust / node bytes | Sequence target | Rust / node bytes |
| --- | --- | ---: | --- | ---: |
| Map header | `0x3d4f6d0` | 702 / 713 | `0x57ce100` | 735 / 735 |
| Array header | `0x3d50270` | 702 / 713 | `0x57ceba0` | 735 / 735 |
| String | `0x41c6110` | 1093 / 1270 | `0x57cf860` | 1307 / 1201 |
| U256 | `0x41fa1b0` | 915 / 915 | `0x57c11a0` | 915 / 915 |
| Unsigned integer | `0x3d517e0` | 1783 / 626 | `0x57d00b0` | 1980 / 405 |

The instruction `49 8d 77 20` at +0xdb selects s, and `45 0f b6 7f 40`
at +0xf3 loads v. The parent loops advance by 72 bytes, including seven
padding bytes. With the serializer byte at +12 set to 1 or 2, nonempty
collections take a separate first-element path. With zero they use the loop
for all elements. Across both parents the interpreter checks 0, 1, 2, 15 and
16 records, both struct modes and all three settings. The recovery byte
is a positive fixint through 127. For 128 through 255 the first target writes
`cc` and the value inline. The second reaches `0x57d0250`.

For each pair the interpreter follows the actual linked callees in both
ELFs. It models memcpy, memmove and allocator calls. It compares 512 direct
cases across both struct modes and every recovery byte, plus 602 growth probes
including 581 allocation failures. Probes cover every capacity from zero to
exact fit for full-width components with v = 127 and 128. They also test
successive allocation failures and the human-readable setting. Each comparison
checks output, result tag, initialized error payload, final capacity and the
sequence of allocation requests. A dash denotes an empty prefix. Failed data
writes retain any marker already written. For example at capacity 144 the
145-byte named case retains `cc` and returns the three words
`0x8000000000000000, 1, 0x2600000003`. Both Rust programs also emit the
expected 512 single-element and ten collection encodings natively.

Negative controls change the s and v displacements in interpreter memory,
substitute the other target assignment, shift each binding by eight and flip
each of the 690 unmasked bytes separately. The public action-wire test
encodes and decodes complete envelopes containing every recorded field.

## Limits and next step

Names and generic instantiations are inferred. The independent binaries
differ from the node at link operands and in helper code. No helper receives
byte credit here. Inputs to the integer writers are limited by the observed
zero-extended byte. Allocator internals, larger integer widths, wider caller
graphs, linked placement and whole-component identity remain separate.
The 626-byte writer at `0x3d517e0` is a candidate for further library matching.
No gate changes.

## Offline reproduction

Use Python 3.14, pyelftools 0.33 for the Rust ELF extraction, Rust 1.95.0
and cached dependencies. The build uses opt-level 3, checked overflow,
ThinLTO and emitted relocations, with eight codegen units for the sequence
build and rustc's default for the collection. Use `--write` on verify.py
only to regenerate the comparison and traces.

```sh
d=research/work-items/RE-005-i3912-signature-rmp-callees
bash "$d/build.sh"
uv run --offline --with pyelftools==0.33 python -B "$d/verify.py"
python3 -B -m unittest -v tests/test_action_wire_signature_rmp_callees_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml --test signature_writers
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
