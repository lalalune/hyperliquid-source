# RE-011 #3918 · paired account rollback and earlier single-row writes

Component evm. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2594ac7e681800af29a759b845cab394f60a8d3d returned Unsupported for
tags 0, 1 and 3. Independent MIT src/node115-transient-rollback-branches/reserve.rs
now applies all three during reverse journal traversal. SHA-256
330fdae2d67a0078ab6661ff0d93c38d35c086e485f1e6d6e4d4926ed12f86f4.

## Reproduce

From root on Linux x86-64 with cached locked crates, work/ and Python
Capstone. Versions in offline.log. Static reading only for node #115.

```bash
d=research/work-items/RE-011-node115-transient-rollback-branches/paired-undo-i3918
python3 "$d/replay.py" >work/paired.log
cmp work/paired.log "$d/offline.log"
bash "$d/check.sh"
```

## Evidence

offline.log records FDE bounds, caller 0x29711f7 via RELATIVE slot
0x64e6d68, selected dispatcher blocks and jump table dwords at 0x942248.
ELF text VAs minus 4096 give file offsets. Table VAs equal offsets.

Tag 1 at 0x5be365e has mode +1, keys +2/+22 and amount +48. The first
lookup at 0x5be3699 leads to masks 0xbd for zero, 0xbf for one and
no flag store otherwise. After wrapping addition at 0x5be3986, two
PCMPEQB comparisons combine the 16-byte prefixes and four-byte tails
using PAND. MOVD zeroes upper lanes so tail equality contributes ones
there. A full mask returns immediately, preserving the credit for equal
keys. Unequal keys reach a second lookup and the same wrapping subtract
at 0x5be39d4 used by tag 4. Null returns branch away before that write.

Tag 0 at 0x5be3427 sets bit 0x10 at value +140. Tag 3 at 0x5be35dc
copies record +24..55 to value +40..71. Both use key +1. In the tested
suffix the older tag 3 overwrites the newer credit only if traversal
continues past the second lookup. These names describe effects only.

## Comparison and limits

Two rustc -O builds each pass 34,944 synthetic suffixes through
JournalImage::revert against whole integers and decoded immediates.
Four modes (including outlying 255 as a branch control), equal keys
and a difference in each of 20 lanes, four flags, optional older
balance and flag writes, present or absent second account, 13 limb
patterns. Six compiled mutations rejected by assertions. An initial
19-byte mutant lacked Rust type inference and was replaced with an
explicit row slice before counting. tests.log includes focused locked
tests, formatting, Clippy and three prior replays including account-undo.

This uses resolved accounts. Missing returns are projections of failure
edges, with no claim about panic behavior or legal producer modes.
No compiled byte placement, normalization, window or gate claimed.
Next connect the nonce at value +104 to tags 5, 6 and 7, preserving
the zero boundary and the flag mask on the reset branch.
