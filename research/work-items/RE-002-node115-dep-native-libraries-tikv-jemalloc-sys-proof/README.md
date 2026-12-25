# RE-002 #3929 · Rust allocator dispatch to tikv-jemalloc-sys on #115

Foundation, native libraries. Can independent Rust explain the five unresolved
tail operands of three registered allocator shims? Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Checkout HEAD was `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The checkout update was interrupted. The three rows also remain relocation-only
in the catalogue at origin/main `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`.
The registry shard, prior bodies and native source-link packet agree across
both revisions and the working tree. Only this packet changes.

## Observations

These are existing `node115-alt-dupkey-w1-` rows, with ELF virtual addresses
as suffixes. The [log](offline.log) retains object and image hex, raw mismatch
offsets, relocation fields, branch targets, native hashes and unwind bytes.

| Start | Rust operation | Raw agreement | Predicted fields | Native destinations in instruction order |
|---|---|---:|---:|---|
| 15cebb0 | allocate | 31/39 | 8/8 | mallocx, malloc |
| 15cebe0 | release | 24/28 | 4/4 | sdallocx |
| 15cec00 | resize | 39/47 | 8/8 | rallocx, realloc |

[Independent Rust](dispatch.rs) produces the prior unlinked bodies byte for
byte. [Replay](verify.py) checks five whole native bodies against the
[licensed source replay](../RE-002-node115-jemalloc-source-link/README.md)
and uses the unique .got R_X86_64_RELATIVE slot for each source entry.
For every object R_X86_64_GOTPCREL it predicts the signed little-endian
field from slot VA plus addend minus field VA. Caller operands supply no
placement input. The comparison checks all other bytes directly and leaves
both inputs intact. All 114 positions agree under these equations, including
20 raw differences. No masks or new window credit. These three rows are
candidates for coordinator review of resolved relocations.

Capstone follows both outcomes of each conditional and requires every
instruction reachable and every terminal jump covered by a relocation.
The .eh_frame_hdr search selects each real FDE. Object PC32 references
identify the corresponding sections. The shared CIE matches exactly,
as do the ranges and empty unwind programs after accounting for padding.
The final object FDE length field is 20 versus 16 in the target, with four
extra zero bytes. The verifier checks target CIE backreferences and
PC-relative starts separately. FDE placement is observed.

The vendor inventory's z_vendor and z_forks path scan gives no jemalloc
pin. In RE-002-build-provenance/provenance-115.json the version evidence
file offset 0x95e057 lands on a NUL. The first digit is at 0x95e058.
The version_ctl and profile-log PC32 references both resolve to that digit.
The source-link probe locks tikv-jemalloc-sys 0.6.1 with stats and profiling,
bundling 5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7.
Replay checks the lock digest and records the public archive checksum.
It reuses the native comparison without rebuilding C.

## Interpretation and limits

For valid power-of-two alignment, the shims use zero flags when alignment
is at most 16 and fits the requested size, otherwise log2(alignment).
Allocation and resize use the ordinary entry for zero flags. Resize tests
the new size and ignores the old one. Release always uses sized deallocation.
For example, alignment 16 with size 8 gives flag 4, while size 16 gives 0.
These are static ABI inferences. The original Rust types, crate versions,
possible local edits outside these bodies, private configuration and runtime
state remain open. A future comparison could trace zeroed allocation
separately. No captured executable ran.

## Replay from root

```sh
p=research/work-items/RE-002-node115-dep-native-libraries-tikv-jemalloc-sys-proof
python3 "$p/verify.py" >work/jemalloc-replay.log
cmp "$p/offline.log" work/jemalloc-replay.log
rustfmt +1.95.0 --check "$p/dispatch.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The log pins tool versions. The verifier runs
`rustc +1.95.0 --crate-type lib -O --target x86_64-unknown-linux-gnu --emit=obj`
with temporary output under work/. Eight one-bit corruptions of in-memory
comparison inputs must fail, one per entry opcode and one per displacement.
The usize alignment control gives 46/33/54 bytes. The x86-64-v3 alternative
gives 36/28/44. Neither reproduces the trio. MANIFEST.sha256 covers the
source, verifier, log and this note. Preflight `make doctor` passed.
`make verify` stopped before packet creation on a digest mismatch for
tools/blob_file_report_115.py in the partially updated tree.
