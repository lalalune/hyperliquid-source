# RE-002 #3929 • Native LZ4 unwind placement on node #115

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db`. All addresses are ELF VAs.

Can public LZ4 objects predict the native stream functions' unwind data without
reading placement operands from those records? This packet adds the offline
verifier, its [raw output](offline.txt), upstream BSD terms and manifest.
No changes to ownership or gates. Both intervals below were absent from
`research/catalogue/data-coverage.json` at the base. They are candidates for
foundation / native-libraries review, with no additional text credit.

| ELF interval, exclusive end | Records | Bytes | Raw differences before placement | After |
|---|---:|---:|---:|---:|
| .eh_frame 0x102a704..0x102ac74 | 26 | 1392 | 179 | 0 |
| .eh_frame_hdr 0xca43ec..0xca44bc | 26 | 208 | linker generated | 0 |

## Observations

The vendor inventory and build provenance JSON mention `lz4_flex` but supply
no native lz4-sys pin. The [source link](../RE-002-node115-lz4-source-link/README.md)
already covers 26 bodies. The verifier checks its full 113539-byte interval
hash against the ELF. For a separate placement test it builds the two C units
from lz4-sys 1.9.4 (archive VCS 0abc0a52af1f6010f9a57640b1dc8eb8d2d697aa,
SHA-256 57d27b317e207b10f69f5e75494119e391a96f48861ae870d1da6edac98ca900).
Only the 14 LZ4 symbol names from the pinned RocksDB source comparison seed
LLD garbage collection. No target destinations enter the link.

* Unrelocated compressBound and setStreamDecode each occur once in target
  text and imply the same translation. Capstone linear decoding of each live
  symbol checks 18 internal direct call sites and callees, including the four
  decompress_safe_continue paths at 0x62ed87d, 0x62eda96, 0x62edac6 and
  0x62edbf3. This checks call edges only, without establishing branch reachability.
* The two preceding lookup rows (indices 133938 and 133939) reference
  [Zstandard peers](../RE-002-node115-zstd-text-tail/README.md) in reverse
  frame order. Starting after the higher PC's record gives 0x102a6e4,
  32 bytes early. Comparing the correctly placed data at that wrong offset
  differs in 1293 bytes. The nine-byte cold fragment ends at the main entry
  and its FDE follows the main FDE. Advancing over both gives 0x102a704.
* The verifier retains GCC record order for live sections, checks the shared
  CIE bytes at the start of .eh_frame and computes each backward CIE distance
  from FDE+4. Each .rela.eh_frame R_X86_64_PC32 field uses the translated
  section VA plus zero addend minus (FDE+8). It checks each range against
  both source section and linked symbol sizes. The log shows object field
  offsets, original and placed FDE hex and generated lookup hex in order.
  Each lookup encodes PC and FDE relative to .eh_frame_hdr. No masks.
  The two CIE comparisons earn no extra credit.
* One-bit changes to the first actual FDE's initial PC and CFI operand and
  the first lookup's frame pointer each fail the byte comparison after the
  positive test. All changes are confined to in-memory data copies.

## Evidence

Change types: non-ui

Test results: On the base above with this packet, `make doctor` passed.
`make verify` failed in verify_packets on the pre-existing digest mismatch
for `../../../src/exchange/src/perp_trade_limits.rs`. Packet checks are isolated.
Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7, Ubuntu GCC
13.3.0-6ubuntu2~24.04.1, rustc +1.95.0 bundled LLD 22.1.2.
GCC flags are `-O3 -fPIC -ffunction-sections -fdata-sections`.

Proof of change: Replay from repository root. The first command stages the
pinned public input once. The verifier checks its digest before extraction.

```sh
curl -fsSL https://static.crates.io/crates/lz4-sys/lz4-sys-1.9.4.crate -o work/lz.crate
p=research/work-items/RE-002-node115-dep-native-libraries-lz4-sys-proof
python3 -B "$p/verify.py" work/lz.crate > work/lzreplay
cmp "$p/offline.txt" work/lzreplay
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

Runtime logs: [Static comparison and controls](offline.txt). No target execution.

## Inference and limits

These matches support compatible C compiler output and unwind placement.
The original wrapper version, any private fork outside these records and
the original build flags remain unknown. LLD ignores unresolved externals
in this layout probe. It does not reproduce the full text link or independently
resolve libc calls, constants or external callers. A next check would bind
the RocksDB caller unwind transitions to the native stream entry records.
