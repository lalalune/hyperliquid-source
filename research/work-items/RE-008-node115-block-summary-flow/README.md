# RE-008 #3926 · Which certificate supplies each block summary field?

Consensus, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b3cb0dcbab. All addresses are ELF VAs with exclusive ends.
Independent Rust reconstruction and bounded static comparison. The
constructor is unmatched. No registration, denominator or gate change.

## Evidence

The [owner analysis](../RE-008-i3926-consensus-ownership-qc-summary-owner/README.md)
established two call paths and a conditional QC selector. The
[consumer](../RE-008-i3926-consensus-ownership-qc-summary-consumer/README.md)
bound the serializer labels. This packet compares the field sources,
conditions and call arguments of an independently compiled constructor
to the target along all 30 structural normal-return paths.

The target FDE spans 0x4e2bbb0..0x4e2c157, 1,447 bytes and 317 instructions.
[compare.py](compare.py) verifies the RELATIVE pointer at 0x64eb2f0
and calls at 0x57e8246, 0x57e8325 and 0x57e8887 by decoding each
containing FDE. [offline.log](offline.log) gives the raw calls, hashes,
external bindings and sample field origins. Field names below are
inferred from the consumer. Offsets are hexadecimal.

Let N be 2^63+1. If input +18 holds N, Q is input +20 and the TC
is absent. Otherwise Q is input +18 when input +a8 holds N, or input
+a8 when it does not. The second choice matters even when both QCs
are present. In the TC case the embedded QC always supplies the high
round and hardfork of the **TC summary**, even if the extra QC
supplies all fields of the **QC summary**.

| Output | Origin |
|---|---|
| 00..17 | Signer vector from the iterator over the selected Q map |
| 18..27 | Hardfork from Q+20 |
| 28, 30, 38 | Round, certified parent round and committed round from Q+30, +38, +40 |
| 40..5f | Block hash from Q+48 |
| 60..7f | N in the first word if absent, otherwise map built from the input +80 iterator |
| 80, 88, 90..9f | When present, TC round, high QC round and hardfork from input +a0, +48, +38 |
| a0, a8 | Transaction slice pointer and count from input +08 and +10 |
| b0 | Saturating successor of input +50 without TC or input +a0 with TC |
| b8..d7 | Result of 0x57e8d40 with tag zero and the block reference |
| d8..e3, e4..f7 | Time and proposer copied from input +110 and +11c |

## Implementation and comparison

[block.rs](block.rs) uses native layout hypotheses including a 72-byte
signature, four-word hashes, a borrowed slice and a 12-byte time with a
nonzero word. The digest body is an opaque ABI stand-in. [model.py](model.py)
uses the MIT [TC harness](../RE-008-node115-tc-projection/README.md)
and restores the [batch 14](../RE-008-node115-consensus-identity-batch-14/README.md)
out-of-line tree step. The two builds agree on the full 1,500-byte
constructor STT_FUNC (321 instructions), its seven relocation records
and the nested comparator inputs. The 53-byte excess rules out both
raw and relocation-qualified equality. No alignment or byte masks are
applied to the constructor. Its frame reserves 0x198 bytes versus
0x158. The model copies the selected block hash after the keys call.
The target copies it before that call.

[flow.py](flow.py) follows straight-line definitions and forks at each
conditional jump. It compares ordered branch predicates, both sides of
conditional moves, the helper sequence, all four-byte cells of each
argument and the defined result cells. It treats stack slots as local
temporaries and uses symbolic input loads, without running either ELF.
Only the observed instruction forms are supported. The low-byte setne
and transfer into a cleared register represent a boolean. Four normal
calls are modeled as opaque operations writing fresh cells via RDI,
with RSI pointing to 16, 72, 72 and 24 bytes respectively. Calls
invalidate volatile registers. This assumes separate input, output and
stack regions, valid Rust values and normal helper returns without
other relevant writes. The comparison excludes push/pop bookkeeping,
frame size, call side effects and the exceptional tail. No inactive
cell may reach a predicate, argument or compared output.

Five paths compare 192 defined bytes each. Only the 56 bytes after
the absent TC niche are excluded. Another 25 paths compare all 248
bytes each. These are CFG paths, without an input feasibility claim.
No path differs. Three controls isolate the following differences.

* Changing the +48 displacement at 0x4e2bf45 to +50 in a private
  comparison buffer alters output +88 on exactly the 25 TC paths.
* Substituting certified parent round for committed round in Rust
  leaves the length unchanged and alters output +38.
* Wrapping increment produces 1,489 bytes and alters output +b0.
  The decoded INC and CMOVNE select MAX on wrap. The checker covers
  inputs zero, MAX-1 and MAX at this expression.

The keys collector 0x5acc370 (856 bytes) and builder 0x4dbffc0
(289 bytes) reproduce their previously registered object hashes.
All 15 four-byte PLT32 or GOTPCREL placements against the recorded
destinations reproduce both complete FDE bodies. No repeat credit.
The inline tree step trial produced a 1,271-byte keys collector.
With the retained step the rounds collector is 864 versus 1,271 at
0x5ba6950. Its 104-byte input and 32-byte output strides are checked.
The digest is 21 versus 831 bytes. Matching arguments do not establish
helper equivalence. Deeper targets, linked data, cleanup, exception
metadata, integrated behavior and full source types remain open.
Next isolate the lifetime of the TC result across map construction
to test whether its slot can share the iterator storage at stack +8.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone,
pyelftools and rustc 1.95.0. [build.sh](build.sh) compiles objects
under ignored work/ using O3, checked overflow, PIE, ThinLTO, one
upstream and 16 local codegen units and three LLVM threads. No target
execution or network access.

```sh
d=research/work-items/RE-008-node115-block-summary-flow
(cd "$d" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$d/block.rs"
bash "$d/build.sh" >work/block-summary.log
cmp "$d/offline.log" work/block-summary.log
objdump -d -Mintel --start-address=0x4e2bbb0 --stop-address=0x4e2c157 artifacts/node/115/hl-node
```
