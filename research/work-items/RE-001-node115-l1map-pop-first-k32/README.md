# RE-001 node #115: `L1Map::pop_first` for a 4-byte key and a `u64` value (0x4de3d10)

- Component: `foundation` (`base/src/l1_map`), issue #3906
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Relocation-qualified, not raw-equal.
- Static analysis and compilation only. The captured binary is never executed and the probe is never run.

## Result

The complete 525-byte FDE `0x4de3d10..0x4de3f1d` equals the compiled
`base::l1_map::L1Map<NonZeroU32, u64>::pop_first` outside its four relocation fields.
That leaves 509 code bytes to compare, and all of them are equal. 512 bytes are raw-equal before placement.
Every operand resolves to the destination the target calls:

| Operand | Destination | Registered as |
| --- | --- | --- |
| `BTreeMap::pop_first` | `0x51d9930` | `node115-rsc-51d9930` |
| `Vec::from_iter` of the tree, for demotion to the ring | `0x5b86270` | `node115-rust-vendor-w5-rust-alloc-5b86270` |
| `btree_map::IntoIter::dying_next` in the cleanup pad | `0x51e0e30` | `node115-w20-sysroot-mono-51e0e30` |
| `_Unwind_Resume` | `0x63f0a50` | import |

This adds one new window, `node115-fp-l1map-pop-first-k32-4de3d10` (525 bytes, foundation). The three callees were
already registered and are not credited here.

## Source

The probe is the [client-cache-map probe](../RE-012-node115-client-cache-map/README.md) without changes, plus one crate,
`n32` (`probe/n32/src/lib.rs`), whose callers use `L1Map<NonZeroU32, u64>` and `BTreeMap<NonZeroU32, u64>` the
way the client cache uses its `u64` map. `pop_first` and its demotion below 32 rows are that packet's
`base/src/l1_map/mod.rs`, unchanged.

## Observations (offline.log)

- The ring rows are 16 bytes: a 4-byte key at 0 and a `u64` at 8. The function returns the key in `eax` and the
  value in `rdx`, with key 0 for `None`. So the key is a 4-byte type with a zero niche. `NonZeroU32` is a layout
  stand-in, not a recovered name.
- With `codegen-units = 4` for `n32` the instance keeps `BTreeMap::pop_first` out of line, as node #115 does.
  With 6 or 16 units ThinLTO inlines it and the instance grows to 719 bytes (control runs at the end of offline.log).
  The codegen-unit count is a build device, not a claim about how node #115 was partitioned.
- The callers at `0x54885ce` and `0x548b70e` are not registered and are not compared here.
  `research/work-items/RE-001-node115-function-owners/owners.tsv.gz` lists `0x4de3d10` as a foundation lead.

## Unknowns

- The real key and value types and their owner.
- Which component the two callers belong to.

This packet closes no gate.

## Reproduce

```sh
bash research/work-items/RE-001-node115-l1map-pop-first-k32/build.sh OUT
python3 -B research/work-items/RE-001-node115-l1map-pop-first-k32/rebuild.py --objects OUT --check
python3 -B research/work-items/RE-001-node115-l1map-pop-first-k32/rebuild.py --check
python3 tools/run_tests.py --only tests/test_foundation_l1map_pop_first_k32_115.py
```

New code is MIT.
