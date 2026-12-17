# RE-001 #3906 · Address-keyed SmallMap readers

Foundation, node #115 Linux x86-64, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline 2f595b75da plus the adjacent
[precompile map packet](../RE-001-node115-precompile-map-27fb8e0/README.md)
for edge, CFI and LSDA checks. Static analysis only.

Do the two MessagePack array/byte-reader pairs with 1,050 and 1,076-byte
extents have the same row layout? The stride, allocation limit and cleanup
calls separate them. Both families also have a matching JSON path.

## Evidence

All ranges below are half-open ELF VAs. The complete FDE PC ranges
agree with the selected Rust STT_FUNC sizes. The direct caller and
call instruction are independently pinned in compare.py.

| Dispatcher / site | Reader range | Element call target | Path | Raw equal |
|---|---|---|---|---|
| 0x2d95a40 / 0x2d95c75 | 0x27cc330..0x27cc66a | 0x1dbc510 (value) | 104 JSON object | 758/826 |
| 0x1976130 / 0x1976313 | 0x27d0310..0x27d072a | 0x1b73e30 | 104 array | 979/1050 |
| 0x1976130 / 0x1976628 | 0x27ea170..0x27ea5a4 | 0x26512e0 | 104 byte iterator | 997/1076 |
| 0x1ba3070 / 0x1ba3253 | 0x27fcbc0..0x27fcfda | 0x1925700 | 112 array | 979/1050 |
| 0x1ba3070 / 0x1ba3568 | 0x27da970..0x27dada4 | 0x2647be0 | 112 byte iterator | 997/1076 |
| 0x2d63b70 / 0x2d63c61 | 0x280bf20..0x280c22a | 0x1dd3330 | 112 JSON | 716/778 |

* 0x1c1f32c calls 0x1976130. The tuple path calls 0x19968d0
  at 0x1b74346. The field bytes at 0x5cb851 read
  "atndovnmsdstruct DeployerState with 5 elements". Builder 0x2da5720
  compares 16 + 4 key bytes 0x68 apart. Drop 0x2779110 frees byte storage
  at +24 and tests a nested map at +48 with a 32-byte stride.
  The JSON object path calls 0x1db9350, then 0x285f6c0 for the key
  and 0x1dbc510 for the value. The last calls 0x1ecec00 at 0x1dbc5a7.
  The same DeployerState field sequence appears at 0x5d4e9b.
* 0x1b6938c in the Book reader 0x1b68ce0 calls 0x1ba3070. The reader
  references "user_states" at 0x5c876e. Builder 0x2da4720 compares
  20 key bytes at stride 0x70. Drop 0x27758d0 calls 0x24722c0 at +88,
  releases eight-byte elements at +24 and tests a map at +56 with 224-byte
  rows. The JSON path agrees on builder, growth slot and all drop targets.
* MessagePack capacity clamps 0x2762 and 0x2492 equal floor(1 MiB / stride).
  JSON starts with zero capacity. Both byte iterations guard count overflow
  using serde_core/src/de/value.rs line 1096 column 17. Each reader references
  "duplicate key" at 0x5f7454. The error calls differ by format.

## Reproduce

Run from the repository root on Linux x86-64 with pyelftools and binutils.
The [check script](check.sh) runs two clean locked offline builds using the
vendored dependencies and rustc 1.95.0, ThinLTO, 16 CGUs, opt-level 3,
overflow checks and saved objects. Only compiled output is inspected.

```sh
p=research/work-items/RE-001-node115-state-map-27d0310
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
for a in 2da5720 2779110 2da4720 27758d0; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+192)) artifacts/node/115/hl-node
done
objdump -d --start-address=0x1b68ce0 --stop-address=0x1b6c2ff artifacts/node/115/hl-node | grep 5c876e
```

Regenerate using compare.py DEPS --write with the saved release/deps
directory. Use the census.py command above with --register instead of
--verify and then make catalogue.

## Implementation and comparison

[src/lib.rs](src/lib.rs) specializes the independent wave 5 SmallMap visitor
on a User newtype over the RE-008 Address and two inferred row layouts. Field names follow
the [earlier exchange records](../RE-008-alt-exchange-book-records/README.md).
The book payload is a layout witness. Its set, ring and nested value
types are provisional. Neither payload decoder is claimed equivalent.

[census.json](census.json) binds [object bytes](bodies.bin), full raw
difference offsets, masks, direct and GOT destinations, source symbols,
frame instructions and LSDA. [Replay log](offline.log) covers both builds.
Six unique compiled bodies, 5,856 bytes, 5,426 raw equal. All 5,416 bytes
outside the 110 four-byte PC32, PLT32 and GOTPCREL fields agree. All six
qualify, zero match raw and zero selected bodies remain unmatched. CFI
instructions and all 440 LSDA bytes agree. CIE, personality, relocated
addresses, helper identity, data layout and vtable closure remain open.
The verifier rejects changed opcodes and changed masked displacements and
checks exact extents. The two additional book candidates 0x2801cf0 and
0x2815370 call 0x2da9cc0 with different drop targets. Neither receives
credit. The initial Address alias generated an 810-byte JSON map for the
826-byte 0x27cc330 target. A separate User newtype with derived Deserialize
reproduced the target key moves, including the overlapping loads at
0x27cc444 and 0x27cc447. The other five source body hashes stayed identical.
This distinguishes code generation without proving the original type name.
Next isolate the other book dispatcher 0x1b01c70 and establish the types
behind its distinct cleanup calls. No gate change.
