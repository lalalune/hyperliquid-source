# RE-001 #3906 · JSON integer vote map rows

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 50268e8fab. Do the JSON paths preserve the two value widths and
cleanup pairs seen in RE-001-node115-foundation-unvalidated-integer-rows?

## Evidence

These are complete .eh_frame extents, half-open ELF VAs. The global vote
reader at 0x4730610 calls 0x3c72620 at 0x47312fe and 0x3c71850 at 0x4731213.
Both visitors check for another key via 0x3f479f0 and then call 0x421a9d0.
Their growth slots 0x64e67f8 and 0x64e6750 both resolve to 0x43bbe20,
which loads row size 32 at +0x2c.

| Range | Caller site | Number reader | Collector / Vec drop | Raw | Outside fields |
|---|---|---|---|---:|---:|
| 0x374d8a0..0x374dbeb | 0x3c72852 | 0x3ef32a0 | 0x3cc3dd0 / 0x36d81d0 | 774/843 | 767/767 |
| 0x37502a0..0x37505aa | 0x3c71a82 | 0x3ef2dc0 | 0x3cb9090 / 0x36d4ec0 | 709/778 | 702/702 |

The narrow path loads a dword at +0x168. The wide path stores a qword
at row offset 24 at +0x6a. MessagePack callers 0x3751d30 and 0x3759c90
use the corresponding collector and drop pairs. These observations support
String keys with wrapped u32 and u64 values. The names in this model are
inferred. Matching the outer visitors does not establish exact Rust types.

## Implementation and comparison

The MIT probe uses the RE-008-alt-oracle-hip3-template L1Map. Calling
next_entry with a shared key type produced 804 and 723 bytes, with
next_key_seed out of line. Specializing the key seed by value while
reading key and value separately gave 840 and 794 bytes, with different
error cleanup. Keeping the specialized seed and using next_entry_seed
reproduces the call split and the error paths. No compiled helper or
MessagePack body is counted here.

Two clean builds agree on the census and bodies. Two relocation-qualified
functions, zero raw-equal functions. 1,483/1,621 raw bytes agree and
1,469/1,469 agree outside 38 four-byte PC32, PLT32 and GOTPCREL fields
with addend -4. census.json retains every field, resolved target, compiled
name, body hash and LSDA. The replay compares CIE and FDE bytes except
the personality, CIE reference, initial PC and LSDA pointer fields, checked
separately. LSDA bytes agree. It checks end-of-map, key error, value error
and duplicate branches and the duplicate key string. Shifted starts and
opcode changes fail. Each changed displacement and each swapped number
reader, collector or Vec drop passes masking and fails binding.

## Results and limitations

has_next_key, wide number reader, custom error and Vec drops qualify in
subsidiary comparisons. Key reader 201/205, narrow reader 387/419,
growth 88/100, peek_error 207/102 and collectors 457/455 differ in
compiled/target length. The panic Location names serde_json/src/read.rs
at 597:9 in the probe and 570:9 in the target. No recursive, allocator,
data, vtable or whole-ELF closure. No gate change. Next compare the
allocation and copy paths of 0x421a9d0 against the key reader.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and sixteen codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-integer-votes
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/key-21-$i"; done
python3 -B "$p/replay.py" work/key-21-1 work/key-21-2 >work/key-21-replay.log
cmp "$p/offline.log" work/key-21-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.
