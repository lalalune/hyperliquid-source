# RE-001 #3906 · Cross liquidation map visitors

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline b911b79cf6. Can the two 923-byte visitors be distinguished
and tied to the optional liquidator_to_assets field?

## Evidence

[liquidate.py](liquidate.py) checks these call chains at ELF VAs.
The enclosing readers load the same field and Cross variant string
at 0x5e75d9 via 0x21b62cf and 0x213675d. The MessagePack path runs
from 0x21b5920 through 0x2009e20 and 0x2125b50 to 0x1fc4410.
The JSON path runs from 0x2135e60 through 0x200aee0 and 0x2128b80
to 0x1fc8bc0. Call sites and half-open .eh_frame extents follow.

| Buffered input | Call | Visitor | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| MessagePack map | 0x1fc4561 | 0x27cba90..0x27cbe2b | 852/923 | 851/851 |
| JSON sequence | 0x1fc8c75 | 0x27e5bc0..0x27e5f3a | 820/890 | 818/818 |
| MessagePack sequence | 0x1fc4499 | 0x27e66c0..0x27e6a5b | 852/923 | 851/851 |

The first uses offsets +56 and +40 and shifts their difference by
six at 0x27cbab2. The last uses +24 and +8 and shifts by five at
0x27e66e2. These are the three non-relocation differences when the
two candidates are swapped. All three cap the input hint at 21845
rows. The cleanup loop walks 48-byte rows with a tree at +24.
0x24415c0 reads the leaf length at +54 and frees 152-byte internal
nodes, consistent with four-byte keys. The builder calls this same
iterator at 0x2dad816.

## Implementation and comparison

[The Rust probe](src/lib.rs) uses the wave5 SmallMap reader with
Address and BTreeSet of a u32 newtype. The field model follows
[the existing request](../RE-002-node115-deps-wave-content/src/types.rs).
The tagged and untagged wrappers instantiate serde's buffered access
types. Their outer variants are probe choices. No enclosing wire
schema or liquidation behavior is claimed.

With six codegen units, the owned MessagePack visitors measured
922 bytes and the JSON sequence 874. Eight reproduce three distinct
bodies on two clean builds. Zero are raw matches. 2524/2736 bytes
agree raw and 2520/2520 outside 54 four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. [census.json](census.json) records
body hashes, operands and destinations, CFI and 192 matching LSDA
bytes. Checks reject the swapped map and sequence, opcode, shift,
capacity, value offset and stride mutations. A redirected builder
survives masking and fails the destination check.

The [log](offline.log) includes comparisons outside relocation fields
for all three row readers, tree drop, vector drop and growth with no
extra registration. Iterator 0x24415c0 is 850 versus 834 bytes.
Builder 0x2dad6e0 has the right length but differs at 145 of 686
unmasked bytes, including a different move sequence after the
collector. Its difference offsets are retained. Next check if a
separate sort caller restores the outlined sort ABI. Other access
forms, helper and data closure, vtables, CIE, personality and
whole-ELF identity remain open. No gate change.

## Reproduce

From the repository root on Linux x86-64. The script prints versions
and checks two offline locked builds with rustc 1.95.0, overflow checks
and ThinLTO. Neither target nor probe runs.

```sh
p=research/work-items/RE-001-node115-liquidate-map-27cba90
bash "$p/check.sh" >work/liquidate-map.log
cmp work/liquidate-map.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
