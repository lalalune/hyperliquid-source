# RE-008 #3928 · What does the jailing tracker drain return?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c93864ce11. Static comparison of the caller and the seven distinct
in-tree functions reached by its direct calls other than unwind resume.
No captured execution. All addresses below are ELF virtual addresses.

## Observations

The [signer handler](../RE-010-node115-signer-handler/README.md) reaches
0x3c3c260..0x3c3cfb1. At 0x3c3c7cc, `e8 5f a2 a3 ff` calls
0x3676a30..0x3676c32 with output at rsp+40 and the key at rsp+144.
This callee adds 24 to the tracker pointer and calls 0x3ce5ff0.
The first word of the result is compared to 0x8000000000000001.
An equal word is returned directly. Otherwise 40 bytes move through
rsp+112 and the leading 32 are used as a second map at rsp.
The second removal at 0x3676aa2 passes 1 in EDX to 0x3ce63b0.
This operand is consistent with Rust's non-null reference to the
zero-sized key (). The callee does not load key bytes through RDX.

On the second hit, 0x3676acb saves 32 bytes. The adjacent container
starting at rsp+72 is consumed separately. Its ring cleanup multiplies
capacity by 12 before calling through 0x64df4a0. Its tree uses the
0x390feb0 loop. At 0x3676b86..0x3676b9a the saved 32 bytes move to
the result. On a second miss the code writes the same absence sentinel.
In both cases the first map's contents are dropped. Ring deallocation
uses a 64-byte stride. On unwind the saved value and intermediate map
can be destroyed independently at 0x3676c17 and 0x3676c1f.

## Inference and independent Rust

[probe.rs](probe.rs) models a consuming operation on a target address.
A missing inner unit entry still consumes the outer row. Success returns
the voter-to-time map and discards the time index. A 20-byte address,
a 12-byte time and the repository's hybrid map produce this layout.
The unused final eight bytes of the outer row, time encoding, header
and set semantics are layout hypotheses. Rust tests check both misses,
repeat removal, independent targets, promotion and demotion.
The two public iterator consumers encourage shared owning iterator code.
Neither consumer is proposed as a recovered entry point.

## Comparison

The checker follows the caller's own object relocation symbols through
the same build. [records.json](records.json) contains the 14 edge pairs,
raw sections, target hashes, resolved destinations for the placed bodies,
frame records, LSDA bytes and differences. The destinations are observed
link constraints. Each placed operand is a zero RELA field with addend
-4 and type PLT32 or GOTPCREL. No masks for placed comparisons.

| Start | Object / target bytes | Equal raw | Equal placed | LSDA comparison |
| --- | ---: | ---: | ---: | --- |
| 0x3676a30 drain | 514 / 514 | 249 | 285 | differs |
| 0x3ce5ff0 outer remove | 950 / 950 | 918 | 950 | 40 equal |
| 0x458e100 ring drop | 262 / 262 | 226 | 262 | 48 equal |
| 0x36cdf70 saved map drop | 155 / 155 | 148 | 155 | absent |
| 0x36d5620 intermediate drop | 108 / 108 | 90 | 108 | 16 equal |
| 0x3ce63b0 inner remove | 864 / 880 | unequal extents | unplaced | differs |
| 0x390feb0 tree step | 938 / 938 | see raw section | unplaced | 20 equal |
| 0x3931db0 tree drop | 194 / 201 | unequal extents | unplaced | differs |

The four matches also agree in CFI after excluding the CIE personality,
FDE header through initial PC, LSDA pointer and trailing zero padding.
LSDA comparison reads the object length at the target FDE's LSDA.
The 108-byte drop references the same ring and tree destructor symbols
as the caller. Wrong destinations, shifted and shortened ranges and
a bit flip at every byte fail comparison. These four helpers already
have registry entries. No new window or gate credit.

The drain reserves 216 instead of 184 stack bytes. The outer temporary
uses rsp+176 instead of rsp+112, shifting the second call by three bytes.
Direct destructuring changes the extent to 482. At 0x390feb0 there
are 763 differences outside the object's four-byte PC-relative fields.
Its CFI differs. Linked allocation, personality and unwind implementations,
deeper edges and the staking denominator remain open. Next test if
sharing the first temporary with the saved map reproduces the caller's
stack allocation while retaining the 40-byte copy.

## Reproduce

From the repository root on x86-64 Linux, Python 3.12.3, pyelftools 0.33,
rustc 1.95.0 (59807616e). The checker builds tikv-jemallocator 0.6.0 from
the existing wave 2 lock, copies src/node115-base/src/l1_map.rs into
temporary build directories, and runs two ThinLTO builds plus the control.
Only independently built tests run. The lock, compiler flags and input
hashes are recorded. See [offline.log](offline.log).

```sh
p=research/work-items/RE-008-staking-take-votes-3676a30
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3676a30 --stop-address=0x3676c32 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3c3c7b5 --stop-address=0x3c3c7db artifacts/node/115/hl-node
```

## Re-pin (2026-12-19)

Commit 59acb350b5 changed src/node115-base/src/l1_map.rs (Large representation
in L1Map::remove), so check.py stopped at `records changed`. Rerunning it
with the new file changes only `base_sha256` (078e5d6b... to 92e1b4a9...);
every object/target length, raw-equal and placed-equal count, the edge
order, both builds and the 482-byte destructuring control are unchanged.
records.json was rewritten with `check.py --write` and MANIFEST.sha256 updated.
