# RE-008 #3928 · CStaking and two map values in pretty JSON

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component staking. Does the state writer omit defaulted fields, and which
writers does it reach through proposals and validator_to_state?

## Evidence

Original ELF virtual addresses with exclusive ends. All three intervals
come from the unwind header and FDE address ranges, decode completely
with Capstone, and are followed by int3 padding. The CFI columns count
instruction bytes including padding. The three target FDEs have no LSDA.
Their backward pointers resolve to one shared 24-byte zR CIE at
0xca6ed8. Its complete bytes agree with the relocation-free CIE
referenced by each object FDE. This comparison excludes the FDE
location and backward pointer encodings, which depend on placement.

| Record | FDE range | Raw equal | Outside relocation fields | CFI |
|---|---|---:|---:|---:|
| CStaking | 0x2c79fa0..0x2c7a463 | 1032/1219 | 1019/1019 | 35 |
| Proposal | 0x241d1b0..0x241d402 | 513/594 | 502/502 | 43 |
| CValidatorState | 0x2c7b260..0x2c7b56c | 688/780 | 688/688 | 59 |

At 0x2ce52f4 the caller loads the nine bytes c_staking at 0x60cd82,
then calls the first writer at 0x2ce533a. This writer stores colon and
space at 0x2c7a02d and calls the stakes encoder 0x2753f90 at 0x2c7a041.
Fourteen key references are local and twelve are in specialized
serialize_field callees. In order they consume the entire string range
0x60cb4b..0x60cced. census.json records every key and reference,
including the literal bytes checked in the compiler object.

Two paths establish the component association independently of proximity.
Each site below was decoded from the start of the enclosing FDE. The
first helper in each chain loads the indicated key, then tail jumps.

| Key | CStaking site | Field helper and jump | Entry helper and call | Collection and call | Value |
|---|---|---|---|---|---|
| proposals | 0x2c7a118 | 0x2ce5bb0 at 0x2ce5bc4 | 0x25b0a40 at 0x25b0b54 | 0x25361e0 at 0x25365dd | 0x241d1b0 |
| validator_to_state | 0x2c7a332 | 0x2ce4d40 at 0x2ce4d54 | 0x25ac230 at 0x25ac344 | 0x252dd90 at 0x252e17d | 0x2c7b260 |

The first value writes title, description, end, votes, proposer, quorum
and category. The final key is in helper 0x24574b0 at 0x459690. The
second writes register_time, last_signer_change_time and delegations_blocked.
Its indirect call through rbp at 0x2c7b450 follows the load at 0x2c7b431
from 0x64df508. The ELF GLOB_DAT entry identifies memcpy@GLIBC_2.14.

## Implementation and controls

Use the project's RE-002-node115-trading-state-encoders type library
from 1a3e8927f7 and its locked dependency graph. The build needs this
commit locally. It extracts only the harness via git archive because
8e5fc0004b split its type library and changed the manifest. roots.rs instantiates
pretty JSON only. Shared and Snapshot are compilation contexts to give
the fields repeated uses. They do not model additional node records.
build.sh removes the five is_default skip attributes within CStaking
in a temporary copy. This encodes retired_signers, native_token_reserve,
disabled_validators, disabled_node_ips and validator_to_state even at
their defaults. The control retains the attributes and yields 1,544 bytes
for the parent with unchanged Proposal and CValidatorState bodies.
This supports unconditional emission in this writer. It gives no rule
about missing fields in a decoder or the types of other snapshot versions.

Two separate optimized builds reproduce the three STT_FUNC bodies,
relocation records, references and CFI. bodies.bin contains 2,593 bytes
concatenated from the post-ThinLTO objects in table order. 2,233 byte
positions agree raw. All 2,209 unmasked positions agree. Mask exactly
34 PC32, 52 PLT32 and 10 GOTPCREL operands of four bytes with addend -4.
Each operand is the last four bytes of a decoded instruction. Reject
a shifted interval, truncation, a flipped opcode and omission of each
individual mask. offline.log records the comparison. No twin credit,
no raw-equal window and no gate change.

## Limits and next comparison

The decoded destinations describe the captured ELF. The object is unlinked.
26 of 33 distinct direct children also agree outside their object relocation
fields. The seven different lengths below are compiled / target. These
checks give no extra registered windows or recursive relocation closure.

| Destination | Bytes |
|---|---:|
| 0x2753f90 | 779 / 586 |
| 0x25a94d0 and 0x2592e20 | 1561 / 1234 each |
| 0x25a1ec0 | 221 / 348 |
| 0x2597070 | 142 / 252 |
| 0x2506190 | 306 / 316 |
| 0x2590000 | 142 / 251 |

RE-008-staking-tracker-writers matches 0x2753f90 separately. Its result
does not close the mismatch in this build. Next isolate the period and
n_keep entry helpers in the shared model. The other GOT slots resolve
via RELATIVE addends. At panic Locations compare the path suffix and
line/column words only. File path lengths differ. The dynamic memcpy
implementation, all helper data and placement, unwind table placement, vtables,
the denominator and full identity remain unresolved.

## Reproduce

Linux x86-64, rustc 1.95.0, Capstone 5.0.7 and pyelftools 0.33.
Use release opt-level 3 with overflow checks, ThinLTO and the manifest's
default release codegen units. No generated executable or capture is run.

```sh
p=research/work-items/RE-008-staking-json-state
d=$(mktemp -d work/staking-json-XXXXXXXX)
for i in first second skip; do bash "$p/build.sh" "$d/$i" "$i"; done
python3 -B "$p/census.py" "$d/first" "$d/second" "$d/skip" >"$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
readelf -Wr artifacts/node/115/hl-node | grep 64df508
objdump -d -Mintel --start-address=0x2c79fa0 --stop-address=0x2c7a463 artifacts/node/115/hl-node
```

For regeneration add --write to the census command. Then use
`python3 -B "$p/register.py"` and `make catalogue`. Registration uses
register_census_delta and the existing staking adapter for fp-staking.

## Catalogue verification

The original build on d4e7351f04 stopped on the shared model pointers
in the 22 REVM lazy opcode records. Upstream 260b5bb1cb corrected those
pointers. The rebased packet uses the upstream loader unchanged.

The catalogue test also stopped at node115-vc15-content-3a8cb60 because
its label says partial. Keep the original evidence and require this
particular dependency comparison to retain its one unmasked difference
at offset 6079. This exception affects no byte counts or staking claims.
