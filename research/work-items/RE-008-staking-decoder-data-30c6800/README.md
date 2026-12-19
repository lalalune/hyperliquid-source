# RE-008 #3928 · Data and unwind identity of seven paired vote and validator decoders

Staking, Linux x86-64 hl-node #115, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 244dc83062. Static only. Do the two copies of each
MessagePack decoder agree on their diagnostic objects, switch destinations
and cleanup metadata?

## Evidence

[Vote trackers](../RE-008-alt-vote-trackers/) supplied the MIT harness,
Cargo.lock, unplaced text and original relocation lists. Its operand check
accepted a relocated data address without requiring the full record to agree.
[Wave 2](../RE-009-i3928-staking-relocations-wave2-115/) placed a subset of
the code references. This check starts at the original compiler objects.
[records.json](records.json) gives half-open FDEs, hashes, raw descriptor
and unwind bytes, dynamic pointers and all PC32 sites to the structures
below. Offsets are in bytes from each FDE start.

| Visitor in harness | First VA | Second VA | First switch group | Second switch group | Words each |
|---|---|---|---|---|---:|
| CValidatorState | 0x307f020 | 0x48acec0 | 0x67241c | 0x805b0c | 472 |
| Proposal | 0x30c6800 | 0x4aa3b80 | 0x687b28 | 0x899540 | 476 |
| CValidatorProfile | 0x31995c0 | 0x4bcfb20 | 0x6c5bcc | 0x8f4fcc | 492 |
| CValidatorAction | 0x31e0c00 | 0x4968b50 | 0x6da330 | 0x84013c | 475 |
| ActionTracker | 0x32379c0 | 0x4982ab0 | 0x6f4330 | 0x848c08 | 527 |
| L1VoteStakes | 0x327bf30 | 0x4ab4e10 | 0x706a30 | 0x89e820 | 468 |
| CValidatorStakes | 0x33a7340 | 0x48b0650 | 0x7615e0 | 0x806dd0 | 472 |

Both Proposal builds reference a seven-element diagnostic at +531 and
a trait table at +538. The first pair resolves to 0x64643c0 and 0x64624d0,
the second to 0x64997c8 and 0x64978f8. All seven pairs use the same two
trait tables. The object has a zero drop slot, size 16, alignment 8 and an
absolute relocation at +24 to serde_core's Expected::fmt for &str.
The RELATIVE entries in #115 both select 0x5c4f180. Six FDEs match the
same 23 instruction bytes. This function loads the formatter's method
from +24 and tail jumps through RCX. The final indirect callee is open.

Across 360 references the two builds agree with 28 distinct .data.rel.ro
objects (576 bytes before dynamic relocation). They include the two
vtables, fourteen string slices, two short-read records and ten Locations.
The latter point to 0x43ca47 at decode.rs lines 569, 574, 588, 593 and
621. For example, Proposal +337 points to the record for 621:17. The
ordinary build here emitted a filename length of 93 at +8 instead of
61. Mapping the locked rmp-serde source directory to the observed vendor
path during compilation resolves that difference. The comparison checks
the whole unrelocated object and the single dynamic pointer, including
the exact length and bytes of each referenced string. Descriptor addresses
are observed from #115 displacements. Multiple copies prevent inferring
them uniquely from content alone.

## Implementation and comparison

Two fresh builds agree on seven compiler bodies and the associated data.
Each body has two selected complete target FDEs. Of 129,578 target code
bytes, 122,840 agree raw and all 122,602 outside the 1,744 four-byte
compiler fields agree. This includes every field in the old lists as a
mask, even where other packets have since placed it. The repeated FDEs
give no additional source coverage. No new byte windows or gate changes.

For each switch group the verifier scans aligned .rodata words for the
first compiler arm and finds exactly one full match. At word offset p,
the signed PC32 value must be function VA + symbol value + addend minus
group VA minus p. Group selection uses no code displacement as input.
All 70 PC32 references predict the linked fields, including repeated
references to the same subtable. The 62 subtable starts partition 6,764
words (27,056 bytes). Adding each subtable base to its signed words
always reaches a decoded instruction boundary inside its own FDE.
CFI agrees after checking the frame links, initial VA, personality and
LSDA pointer separately. All 2,560 object LSDA bytes agree at the
corresponding target addresses. No claim about padding after those bytes.

Every group shifted four bytes fails, as does changing bit zero in each
arm separately or using the wrong PC32 addend. Mutating each descriptor
and redirecting its slot fail independently. The vtable control redirects
to the otherwise identical body at 0x1529d40. See [offline.log](offline.log).

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0
(59807616e), release ThinLTO with overflow checks. Run from repository
root with the locked crates cached. The verifier reuses the original
object reader and the row208 CFI verifier. Only Cargo build scripts and
offline analysis run. No target execution.

~~~sh
p=research/work-items/RE-008-staking-decoder-data-30c6800
bash "$p/build.sh" work/decoder-a
bash "$p/build.sh" work/decoder-b
python3 -B "$p/verify.py" work/decoder-a work/decoder-b >work/decoder.log
cmp "$p/offline.log" work/decoder.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_alt_state_decoders_115
objdump -d -Mintel --start-address=0x30c6800 --stop-address=0x30c99de artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5c4f180 --stop-address=0x5c4f197 artifacts/node/115/hl-node
~~~

Append `--write` to the verifier command to regenerate records.json.
To reproduce the filename control, use the original vote tracker build
without --remap-path-prefix and inspect the length of the record named
by the Proposal relocation at +337. The original stand-in types and
provisional component attribution still apply. This check establishes
neither the owners of all copies nor the identity of all helpers or the
complete ELF. Next follow the Proposal decoder's PLT32 edges into the
two map readers at 0x2fba770 and 0x480c840.
