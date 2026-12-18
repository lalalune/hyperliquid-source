# RE-008 #3928 · Hard voter iterator in the jail vote tracker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. Staking call path, foundation / rust-alloc
dependency. Base 34abd96e43 and the preceding lane packet
[retired votes](../RE-008-staking-retired-votes/). Only the iterator
at 0x238a560 is proposed for registration. No acceptance gate changes.

## Question and evidence

What does the hvs collector do with a tree-backed hard voter entry?
The previous CStaking.jvt build reached a five-byte jump to a 178-byte
iterator. In #115 both 0x2540a2f and 0x2540a5e inside the measured
0x25408c0 collector call the same 316-byte function. The replay checks
the parent digest, extent and both E8 operands. The previous packet
retains the full path from CStaking and its differing helper.

| Complete FDE | Compiler symbol | Raw equal | After relocation |
| --- | --- | ---: | ---: |
| 0x238a560..0x238a69c | hvs_next | 292/316 | 316/316 |
| 0x1d67e00..0x1d67eca | next_leaf_edge | 202/202 | 202/202 |
| 0x1c62800..0x1c62813 | into_kv | 11/19 | 19/19 |

The count at iterator +0x40 selects the zero return at 0x238a56e.
Otherwise the count decreases before a front-state check. Missing
state and exhausted ascent take different unwrap paths. Both compiler
Location records match the complete 95-byte navigate.rs path at
0x43a956 and line/column pairs 161/36 and 534/47. GOT 0x64df830
resolves to 0x1680c10. Descent follows +0x90 and ascent uses +0x8c
and +0x8e. Finding a row calls next_leaf_edge at 0x238a67e and
into_kv at 0x238a686. The latter loads the exact 75-byte diagnostic
at 0x5cd6d0 and calls panic_nounwind via 0x64e1f18 to 0x1680c90.

This directly ties the uninhabited l1::hard_quorum_policy::NoVoter
diagnostic to the staking collector. A successful hard voter row
cannot be yielded by this specialization. No map contents were
observed. Clock is a 12-byte layout witness for the inferred Time
value. Neither its nominal type nor original build partitions follow
from the bytes. The Rust probe uses the standard library and a separate
rlib with an empty enum to reproduce the crate-qualified diagnostic.
It follows the two-unit build approach of
[the bridge iterator pair](../RE-005-node115-bridge-request-mutation/withdrawal-iterator-pair/).
No private source or compiler bytes are embedded in the probe.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and
pyelftools 0.33. The script uses fresh directories under work/, no
Cargo resolution, and never runs the node or any compiled probe.

~~~sh
p=research/work-items/RE-008-staking-hvs-iterator
python3 -B "$p/census.py" > work/hvs-replay.log
cmp "$p/offline.log" work/hvs-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x238a560 --stop-address=0x238a69c artifacts/node/115/hl-node
~~~

The two independent builds each run the following from a fresh copy
of the Rust inputs.

~~~sh
rustc +1.95.0 -O --crate-type rlib l1.rs
rustc +1.95.0 -O --edition=2021 --crate-type lib --extern l1=libl1.rlib -Ccodegen-units=2 --emit=obj step.rs
~~~

Use `--write` on census.py to regenerate the compact outputs. Register
with `python3 -B "$p/register.py"` and `make catalogue`. bodies.bin
is the original unlinked iterator. census.json keeps both byte streams,
object relocation kinds, symbol bindings, destinations and unwind bytes
for all three functions. Only genuine four-byte PC32, GOTPCREL and
PLT32 fields with addend -4 are excluded from the registry comparison.
The separate placed comparison uses destination minus four minus field
VA and compares every byte. Destinations were observed in the target.
The replay rejects either one-byte shift, truncation, each missing or
retargeted field and a low-bit flip at every unmasked byte. One codegen
unit gives 270 bytes. Eight- and sixteen-byte values give 276 and 320.

## Accounting and limitations

The iterator's CFI and 16-byte LSDA agree. Its CIE agrees after
placing the personality reference via 0x64efa28 to 0x5cad7b0.
Both helpers use the same zR CIE. The leaf-edge FDE has four extra
trailing DW_CFA_nop bytes in the object. Its code already has a
rust-alloc registration. The into_kv adapter has
[prior bridge evidence](../RE-001-i11389-r6w30-bridge-no-voter/).
Neither helper is counted again. The two matching instruction
patterns at 0x37cd3f0 and 0x513d120 have different call targets and
are excluded. No vtable dispatch appears in the iterator. The core
and personality destinations are checked but their implementations,
transitive data, full link placement, other map paths and the staking
denominator remain open. Next test the effect of inlining the step at 0x2387b20
behind the jailed-signers writer at 0x25bcc00.
