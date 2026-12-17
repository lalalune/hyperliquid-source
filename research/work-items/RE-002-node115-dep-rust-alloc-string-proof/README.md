# RE-002 #3929 · String formatting in Linux x86-64 node #115

Dependency rust-alloc, foundation. Static ELF VAs before load bias. Target
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `b7afab26968638c5f50e58fd5f8796fe725a398a`. Can two builds of a
std-only writer reproduce outstanding String writer calls, including the
two FDE twins at 0x473c660 and 0x474bf30?

## Observed results

| Selected full FDEs | Count | Unlinked equal bytes | Linked equal bytes |
| --- | ---: | ---: | ---: |
| Five compact write_char and write_str pairs | 10 | 1,731 | 1,780 |
| Mixed probe write_char | 21 | 5,595 | 5,670 |
| Total | 31 | 7,326 | 7,450 |

All 31 are raw equal after placement, zero normalized-only or unmatched.
These are existing windows selected for unequal bytes in the baseline
catalogue. Gain 124 equal positions with no new address coverage. For
coordinator review, each offline.log body row gives VA, offset in placed.bin,
length, original equal count and linked SHA-256 (also target SHA-256 for
that body). Pair rows give write_char slot VA, char and str code VAs,
reserve VA and size. No registry or gate changes.

## Evidence and inference

The vendor inventory searches z_vendor and z_forks paths. It supplies no
version pin for this sysroot module. Both that inventory and build provenance
are checked for the target digest. ELF .comment, the /rustc/ commit path
for library/alloc/src/string.rs and the installed liballoc digest agree with
[sysroot identity](../RE-002-node115-rust-sysroot-identity/README.md).
The log pins rustc, LLVM, liballoc and extracted function hashes. probe.rs
uses only std. The compiled portions in placed.bin use Rust's MIT option
(see rust-LICENSE-MIT). The verifier runs neither the probe nor the node.

* With rustc +1.95.0 probe.rs -O -Clto=thin -Csave-temps the probe emits
  259/97-byte methods. Adding --cfg mixed introduces a Vec<u64> reserve
  use and changes the methods to 270/108 bytes. This reproduces the
  RE-011-alt-evm-decoders and sysroot-residual-census writer shapes.
  The mixed char slow path passes two extra unit arguments in ECX and R8D
  (e.g. 0x16d68aa and 0x16d68af). This supports a specialization difference.
  Neither flags nor other source types in the actual link are uniquely known.
* Decode .eh_frame_hdr and each real PC-relative zR FDE, check full
  STT_FUNC extents, reachable instructions, branch boundaries and calls.
  The probe's vtable relocations at +24/+32 share the target order
  write_str/write_char. Require RELATIVE method pointers, size/alignment
  24/8, two flanking code pointers and consecutive FDEs. This supports
  String dispatch even where the sibling bytes also match serde_json.
  It does not identify unique owners or prove the drop and write_fmt bodies.
* Both methods reference the same reserve section in each object.
  For compact pairs predict the nearest of nine compatible reserve FDEs
  using the char VA. Only for helper selection, ignore three four-byte
  call fields at offsets 57/91/107 (111-byte probe) or 69/103/119
  (123-byte RE-011 census). Check the selected helpers' direct grow edges
  to adjacent 120/206-byte FDEs and both indirect edges to 0x141e264.
  Proximity is a heuristic. These helpers are outside the measured set.
* For the 21 mixed cases use the actual sibling write_str call as an
  external observation. Verify its complete 108 bytes, including memcpy,
  and check reserve against eight linked 142-byte sort-reverse references
  or the probe's 127-byte form excluding fields 73/107/123. The twins
  both reach 0x474e640. [Earlier work](../RE-002-node115-fmt-string-link/README.md)
  predicted siblings from char. We never use those linked sibling predictions
  as input. This is a shared-destination consistency check conditional on
  a separate ELF call, not independent recovery of global link order.
  No sibling credit here.
* Place all 36 measured fields as signed S+A-P (addend -4), PLT32 direct
  reserve and GOTPCREL to the unique memcpy GLOB_DAT at 0x64df508.
  No measured operand is copied or masked. Flipping bit zero of each
  reserve displacement preserves length but fails decoded call validation
  in all 31 cases.

No private modification is needed to explain these bytes. Local forks
elsewhere, original build graph, deeper helper closure and runtime behavior
remain unresolved. Next check the two compact reserve specializations
against independently linked finish_grow bodies.

## Offline replay from checkout root

```sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-rust-alloc-string-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" > work/alloc-string-replay.log
cmp "$p/offline.log" work/alloc-string-replay.log
cmp "$p/placed.bin" work/astr/placed.bin
```

The log comparison assumes the tool versions printed there. Temporary
compiler outputs stay under work/astr. No Cargo inputs or network required.
