# RE-001 #3906 · Map membership on the vote dispatch path

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ea08a19031. Static analysis. Can the integrated
[L1Map](../../../src/node115-base/src/l1_map.rs) explain the boolean
lookup before the conditional call to 0x243e180?

## Observations

The .eh_frame FDE at 0xd94bb8 covers [0x2d9a900,0x2d9a9e2) in ELF
virtual addresses. In caller 0x28cd7a0, signed table entry 43 at
0x5fc024 + 43×4 selects 0x28cde90. That arm copies 16 + 4 bytes from
the payload, passes the address of the field at +0xf70 and calls
0x2d9a900 at 0x28cdeb1. A true result in AL branches to 0x28d5e01.
On false, 0x28cdecd calls 0x243e180 on the field at +0xf08 with the
same key. [offline.log](offline.log) includes the original bytes.

The test at 0x2d9a913 selects the tree for the signed minimum sentinel.
A missing root returns false. Each node supplies a count at +0x246 and
keys at +0x168, advancing by 20. The code calls memcmp for 20 bytes,
returns true on equality and descends through +0x248 + 8×index if
height remains. The other representation calls 0x24c6070 and returns
true for a zero result discriminator. This is the wrapped deque search
already compared by [the map search packet](../RE-001-node115-foundation-map-search/).
The same key and value widths occur in [the retention probe](../RE-002-node115-dep-rust-alloc-btree-proof/).

## Compiled comparison

[membership.rs](membership.rs) uses a 20-byte array and a 32-byte
value layout. Concrete types and the policy of the enclosing arm are
unresolved. This isolated standard-library probe has no external crates.
Two rustc 1.95.0 builds produce one relocation-qualified caller, 218/226
raw and 218/218 outside two four-byte fields with addend -4. The GOTPCREL
at +48 resolves to GLOB_DAT memcmp at 0x64dfb50. The PLT32 at +193
calls the separately compiled deque search. That symbol gives 435/455
raw, with five GOTPCREL references to the same slot. No helper credit.

[search.py](search.py) checks both FDEs, CIE, CFI and absence of LSDA.
The helper object has four additional trailing CFI padding bytes.
[census.json](census.json) retains operand and hash records. Each single
low-bit flip and both caller shifts fail with destination checks.
Only this caller passes among 226-byte FDEs in [0x2d98000,0x2daf000).
Runtime libc selection, indirect callers and final placement remain
open. Next trace the type of the +0xf70 field through the state reader.
No acceptance gate change.

## Reproduction

From the repository root on Linux x86-64, with assertions enabled.
The script records build flags, input digest and tool versions.
No captured binary or probe runs.

```sh
r=research/work-items/RE-001-node115-vote-membership-2d9a900
bash "$r/check.sh" >work/membership-replay.log
cmp "$r/offline.log" work/membership-replay.log
(cd "$r" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x28cde90 --stop-address=0x28cded7 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d9a900 --stop-address=0x2d9a9e2 artifacts/node/115/hl-node
```
