# RE-001 #3906 · IndexMap::contains_key with a 20-byte key (0x46dc450)

Foundation part 7, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One window, 127 bytes, compiled from source with rustc 1.95.0. No gate change.

## Observations

- 0x46dc450..0x46dc4cf is one complete FDE. Its only direct caller is 0x38c0205 inside the CoreWriter
  RawAction parser 0x38bf120 (evm), one of the three user-address checks listed in
  RE-011-i3918-corewriter-parser-emulation.
- The body reads `len` at +0x10 of the map, returns false for 0 entries, compares a 20-byte key
  (16 + 4 byte pcmpeqb) with the key at +0x48 of the single bucket for 1 entry, and otherwise calls
  0x4717440 (registered: RandomState hash of a 20-byte key, SipHash keys at +0x38/+0x40) and
  0x3ed26e0 (registered: indexmap IndexMapCore::get_index_of) and returns `result == Some`.
- This is the shape of indexmap 2.x `IndexMap::contains_key` with `get_index_of` inlined:
  `[] => None, [x] => key == x.key, _ => core.get_index_of(hash(key), key)`.

## Implementation and comparison

harness/src/main.rs (indexmap =2.5.0, ThinLTO, codegen-units 16, overflow checks) defines stand-in
types `User([u8; 20])` with a `Hasher::write` hash and `Val([u64; 8])`, which give the bucket layout
(key at +0x48). The 64-byte value is a layout-equivalent stand-in: the real value type of the
CoreWriter map is not known. `useb::ck` is a never-inlined wrapper whose whole body is
`m.contains_key(k)`; its compiled body is that of contains_key. Its two PLT32 calls go to the harness
`IndexMap::hash` and `IndexMapCore::get_index_of`, the same roles as the #115 callees; those harness
callee bodies are not compared or credited here.

| Range | Bytes | Raw equal | Outside relocation fields | Owner |
| --- | ---: | ---: | --- | --- |
| [0x46dc450, 0x46dc4cf) | 127 | 120 | equal (2 PLT32 fields, function operands) | foundation / vendored-crates (indexmap) |

The owner table names `component:evm` as lead (its caller); the code is a published-crate generic, so
it carries the vendored-crates dependency tag. Unwind: tools/unwind_compare_115.py reports range, CIE,
personality, LSDA equal; CFA instructions equal with different trailing padding (offline.log).

Negative results (offline.log): with no explicit codegen-units in the profile this box builds the
wrapper as a 15-byte call of an out-of-line `IndexMap::get_index_of` (IndexMapCore inlined into it);
codegen-units 1, 2 and 3 give the same; 4 gives the 127-byte body, as does 16. The harness therefore pins
codegen-units = 16.

## Reproduce

```sh
p=research/work-items/RE-001-node115-foundation-p07-indexmap-contains-key
bash $p/build.sh "$TMPDIR/ckA"; bash $p/build.sh "$TMPDIR/ckV" v0
python3 -B $p/census.py --write "$TMPDIR/ckA/release/deps"
python3 -B $p/census.py --names "$TMPDIR/ckV/release/deps"
python3 -B $p/census.py --register
python3 -B $p/census.py --verify --rebuild "$TMPDIR/ckA/release/deps"
(cd $p && sha256sum -c MANIFEST.sha256)
```
