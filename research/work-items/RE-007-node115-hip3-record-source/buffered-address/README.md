# RE-010 #3920 HIP-3 buffered address formatter and caller

Component dex-registry. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e878a1d6252b0300dfe136da3fba718a5b8425ef.

## Evidence

Change types: non-ui

Proof of change: sequence-edges left a 1,184 versus 701 byte gap.
The independent User probe with impl-serde still produces five 1,174
byte candidates. None gets body credit. Instead the existing licensed
BTreeSet<H160> build from RE-001-i3925-vaults-btreeset-collect-seq
supplies a complete 701-byte comparison. Its earlier record left the
0x229912f caller unattributed. See buffered-ends for the HIP-3 pair path.

ELF VAs. The tail jump at 0x229912f enters 0x2228ba0. A high count
word selects staging. The iterator result at 0x2228ce8 selects end
on null. Both destination choices use RBX loaded at 0x2228cca via
0x64e4d08, a RELATIVE relocation to 0x2eabb50. At 0x2228d22 and
0x2228d65 the arguments specify 42 bytes of room, the iterator key,
20 input bytes and no nibble suppression. The formatter stores 0x7830
little endian and indexes the lowercase alphabet. Its initial guard
requires more than 41 bytes for this input. Both paths call 0x25e8bf0.
Only the staged path checks and increments its u32 count on success.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33, rustc 1.95.0 (59807616e, LLVM 22.1.2), in fresh build directories:

~~~bash
set -e
d=research/work-items/RE-007-node115-hip3-record-source/buffered-address
for f in work/i3920/{fresh,real2}; do
    python3 -B "$d/build.py" "$f"
    bash "$d/locations.sh" "$f"
done
python3 -B "$d/check.py" work/i3920/{fresh,real2}
~~~

build.py adapts RE-010-dex-sub-deployer-loop/census.py in disposable
copies using user.rs and the MIT/Apache-2.0 impl-serde 0.4.0 vendor.
Offline metadata adds the path dependency before locked ThinLTO release
builds with overflow checks, 24 library units and import limit 100.
The parent harness applies inline hints to write_marker and the
unknown-length constructor. locations.sh separately compiles the same
vendor with the observed source path remap. No captured execution.

## Implementation and comparison

Runtime logs: [offline.log](offline.log) includes complete decoded FDEs,
source bytes, operands, target hashes, RELA entries and CFI comparison.
The 701-byte object agrees at 654 bytes before placement. The formatter
agrees at 338 of 398. All 13 and 15 respective signed PC-relative
operands use addend -4 and observed destinations. No masks. Entry and
each operand bit flip break equality. Six panic location records have
matching line and column but different path lengths before remapping.
After remapping all six records, referenced path, digit alphabet and
assertion text agree. Three panic slots resolve to FDE starts.

## Results and limitations

Test results: Two builds agree on formatter bytes with and without
path remapping. Both comparisons match in full after placement.
These existing dependency windows add no first-party bytes. No new
registration or gate requested. Dynamic helper bodies, independent
link layout, vtables, the negative association result and whole-ELF
identity remain open. Next test the resolved string writer against
the owned Rust wire output.
