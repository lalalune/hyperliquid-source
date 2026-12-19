# RE-012 #3911 · IP limiter AlertConfig initial JSON decoder

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base def114e978. Can the initial one-field struct visitor be rebuilt
with its unknown-value parser inlined and its I/O error drop outlined?

## Evidence

The [initial file reader](../RE-012-node115-ip-config-reader/) calls
0x47798c0 at 0x47737fe. That JSON entry calls **0x477ad40** at
0x4779905. The decoder's FDE ends at 0x477bbcb exclusive, file offsets
0x4779d40 through 0x477abca inclusive. [Records](records.json) retain
the two calls, complete decoder bytes, raw differences and RELA entries.
All code and data addresses are ELF VAs unless marked as offsets.

The object and list branches at 0x477adb9 and 0x477adc2 share an unsigned
value reader at 0x477abb0. The object path tests length 27 at 0x477aee7
and compares overlapping chunks at 0x451970 and 0x4558d0. Both the missing
and duplicate diagnostics refer to the full key at 0x7e1a0c. The Expected
tables at 0x6496db0 and 0x6496e58 select 0x5c4f180 and 0x47831a0. The
former takes the string slice for the one-element diagnostic. The latter
refers to the 18-byte struct name. These observations and the
[existing file implementation](../../../src/net-utils/src/rate_config/file.rs)
support the derived single-u64 model and first-party transport attribution.
The [reload decoder](../RE-002-node115-elf-json-struct-readers/) at
0x526d450 is a separate specialization with a different helper partition.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, pyelftools 0.33. Use fresh output directories.

```sh
set -e
d=research/work-items/RE-012-i3911-alert-decoder
w=work/i77
bash "$d/build.sh" "$w/first"
bash "$d/build.sh" "$w/secondbuild"
python3 -B "$d/check.py" "$w/first" "$w/secondbuild" >"$w/replay.log"
diff -u "$d/offline.log" "$w/replay.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$d"/*.rs
python3 -B -m unittest -v tests/test_transport_ip_config_reader_115.py
CARGO_TARGET_DIR="$PWD/$w/rust" cargo +1.95.0 test -j4 --offline --locked --manifest-path src/net-utils/Cargo.toml --features rate-files,serde_json/raw_value,serde_json/unbounded_depth --lib json_accepts_one_element_sequence_or_struct_and_checks_integer_range
python3 -B tools/byte_window_overlaps.py
```

The Rust fixture exercises the independent reader with a list, escaped
key, unknown key, zero, u64 maximum, overflow, missing and duplicate fields
and invalid input. No node, visor or comparison driver was run. To refresh
the evidence use the same check.py invocation with `--write --register`,
then `make catalogue`. The channel-forwarder registration routine handles
the transport shard and the index evidence hashes.

## Implementation and comparison

The [model](model.rs) uses serde 1.0.229 and serde_json 1.0.152 from
src/net-utils/Cargo.lock with raw_value and unbounded_depth. The allocator
comes from [the writer lock](../RE-012-i3911-a-savep/Cargo.lock) via
tikv-jemallocator 0.6.0. The other JSON version in that lock is unused.
[Build flags](build.sh) include PIE, level 3, checked overflow, 16 codegen
units and ThinLTO. The generic cleanup users follow the
[second reader experiment](../RE-002-node115-elf-json-struct-readers/src/main.rs)
using safe owned arguments. They model codegen context only. The control
removes them and produces two calls to ErrorCode drop and a 3,645-byte
body. The successful build instead calls the 206-byte io::Error drop at
0x477a7e0 twice. Neither this technique nor the resulting instructions
identify the original crate graph or exact package versions.

## Results and limitations

[Offline replay](offline.log) reports one selected FDE, zero raw-equal,
one relocation-qualified, zero unmatched. Both builds reproduce
[the compiler body](rebuilt.bin). Raw agreement is 3,455/3,723 bytes.
The comparison excludes only the 69 four-byte PC32, PLT32 and GOTPCREL
fields from the rebuilt object. All 3,447 other bytes agree. Replay checks
all 35 referenced addresses, including the unwind PLT import, GOT targets,
33 switch offsets and the two vtables. All single-byte flips, a one-byte
shift and truncation fail. The FDE instructions agree modulo four extra
trailing DW_CFA_nop bytes in the object. FDE length, CIE pointer, initial
PC and LSDA pointer differ. All 140 bytes of the exception table agree.

The 14 helper comparisons are uncredited witnesses. Their own transitive
relocations, the GOT callees' implementations, CIE/personality placement
and global data layout remain outside this comparison. Panic source
coordinates and file suffixes agree, full paths differ. No raw link,
whole-component denominator, runtime equivalence or gate change is claimed.
Next isolate the tracker constructor's cleanup groups at 0x477dea0.
