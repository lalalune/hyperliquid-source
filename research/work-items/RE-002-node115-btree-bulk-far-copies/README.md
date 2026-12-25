# RE-002: do the far copies 0x4cccd80 and 0x4d12930 of the paired-map bulk_push match the compiled body?

- Component ID: `foundation`, dependency `rust-alloc` (issue #11390, Rust `alloc` code)
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: rustc 1.95.0 (59807616e 2026-04-14) sysroot `alloc`; the probe of
  [RE-001-foundation-map-loaders](../RE-001-foundation-map-loaders/) (build.sh, main.rs), reused unchanged
- Claim status: observation for the byte, unwind, data and helper comparisons; the key and value types are the
  map-loaders stand-ins, not the node's names
- Scope included and excluded: two complete `.eh_frame` FDEs, [0x4cccd80, 0x4ccdb53) and [0x4d12930, 0x4d13703),
  3,539 bytes each. RE-001-foundation-map-loaders registered the same body at 0x1cfc450 and 0x1d3caf0 and named these
  two as further twins outside its lane without registering them. Their callers and callees are not registered here
  (every direct callee is already registered by other packets).

## Result

| Attribution | Function | Bodies | Windows | Bytes | Bytes outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| rust-alloc | `NodeRef::bulk_push` (`BTreeMap` built from a sorted, deduplicated `vec::IntoIter`) | 1 | 2 | 7,078 | 6,790 |

The compiled body (SHA-256 `f39db60d...c7219c`, the same 3,539 bytes as RE-001-foundation-map-loaders/bodies.bin)
equals both FDEs at all 3,395 bytes outside its 36 four-byte relocation fields (3,399 raw-equal bytes each). The CFI
program and the 176-byte LSDA are equal for both.

## Evidence (observed in the node)

- Callers (direct `call`, from the FDE scan): 0x4cccd80 from 0x5168f60 (site 0x516904f) and 0x516b470 (0x516b549);
  0x4d12930 from 0x516a0c0 (0x516a199) and 0x516cfe0 (0x516d0cf).
- The far copies differ from 0x1cfc450 in 13 of the 36 fields, all resolved in census.json: seven direct calls to six
  far-context helpers and six data references to far-context copies of the panic data.

| Near (0x1cfc450) | Far | What |
| --- | --- | --- |
| 0x24444f0, 0x2448aa0 | 0x51dfbc0, 0x51dda90 | the two `btree_map::IntoIter::dying_next` (938 B) |
| 0x2826ac0 | 0x59d3350 | `<vec::IntoIter<(K, V)> as Drop>::drop` (192 B), element drop 0x594d6e0 instead of 0x277ab00 |
| 0x26aa660 | 0x4de9140 | drop of the inner map (171 B) |
| 0x1c560a0 (2 sites) | 0x4c2ba80 | drop of the value (362 B), calls 0x51dfbc0 and 0x51dda90 |
| 0x1c5d3b0 | 0x4c329a0 (0x4cccd80), 0x4c31a90 (0x4d12930) | drop of the `DedupSortedIter` (91 B) |
| 0x5cd6a8, 0x5cd888 | 0x913338, 0x913518 | `assertion failed: len > 0`, `assertion failed: old_left_len >= count` |
| 0x641fa70, 0x641fbd8, 0x641fae8, 0x641fb00 | 0x649a468, 0x649a5d0, 0x649a4e0, 0x649a4f8 | btree/node.rs Locations 367:9, 1538:13, 698:9, 240:77 |

- Unchanged fields: the GOT slots of `_rjem_malloc`, `_rjem_sdallocx`, `memcpy`, `memmove`, `panic`,
  `handle_alloc_error`, `unwrap_failed` and `panic_in_cleanup`, the string 0x4585c0 (`idx < CAPACITY`) and
  `_Unwind_Resume`.
- Each far helper equals the compiled helper of the same symbol outside that helper's own relocation fields (raw-equal
  bytes: 906, 906, 172, 164, 336, 72), and its call/data destinations are checked (census.py `helper`). Each string and
  Location equals the probe's bytes; each Location's pointer resolves to the `library/alloc/src/collections/btree/node.rs`
  path. The far `dying_next` bodies reference far Locations 0x64a36e8 and 0x64a37a8 instead of 0x642fba8 and 0x642fc20.

## Implementation and comparison

No new Rust: census.py loads the probe objects that RE-001-foundation-map-loaders/build.sh compiles (rustc 1.95.0,
opt-level 3, overflow checks, 4 codegen units, ThinLTO, import limit 120, v0 symbols; two builds `a` and `b` must be
equal), checks that the selected `bulk_push` body is the one map-loaders recorded, and reuses that packet's helper,
data and unwind checks. Its twin scan must find exactly 0x1cfc450, 0x1d3caf0, 0x4cccd80 and 0x4d12930.

Controls, per window: every one of the 28,312 single-bit changes is rejected; each of the 36 fields redirected by one
is still masked-equal but rejected by the destination check; the body shifted by one byte either way and the length
changed by one are rejected; the other far copy's cleanup at +0xdbf is rejected; the near-context destinations at all
13 differing fields (the bytes of a far copy rewritten to 0x1cfc450's targets) are rejected.

## Results and limitations

- 2 windows, 7,078 bytes, dependency `rust-alloc`; no first-party credit and no gate change.
- The key and value types are the map-loaders stand-ins (`[u8; 32]` key, two-map `ValueState`); the binary shows only
  layouts, not names. The first-party callers 0x5168f60, 0x516a0c0, 0x516b470 and 0x516cfe0 are not compared.
- With these, all four FDEs of this body are registered.
- Next question: which first-party loaders are 0x5168f60..0x516cfe0, and are they the far-context copies of the
  map-loaders callers 0x23a3660, 0x23a5cb0, 0x23a6eb0 and 0x23b91b0?

## Reproduce

```sh
P=research/work-items/RE-002-node115-btree-bulk-far-copies
python3 -B $P/verify.py            # builds the map-loaders probe under work/, reruns census.py, compares offline.log
d=$(mktemp -d work/far.XXXXXX); bash research/work-items/RE-001-foundation-map-loaders/build.sh $d
python3 -B $P/census.py $d         # asserts census.json and bodies.bin are current; --write regenerates them
python3 -B $P/register.py          # overlap check, then the two rows go to research/byte-windows/dep-rust-alloc-02.json
```

Tools: rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, pyelftools 0.33, Capstone 5.0.7. Static analysis only;
neither the node nor the probe is executed.
