# RE-007 #3916 · Oracle MessagePack readers

Risk, node #115, Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 776eea9875 and [SpotClearinghouse dispatch](../RE-007-risk-spot-clearinghouse-dispatch/).
Can one Rust Oracle model reproduce the marker, array, map, error and
unwind paths of both Clearinghouse callees? Both complete FDEs qualify
as rmp-serde instantiations. No first-party or helper credit. No gate change.

## Reproduce

On Linux x86-64 at the repository root, with pinned inputs present, run

```sh
p=research/work-items/RE-007-risk-oracle-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/oracle-dispatch.log
cmp "$p/offline.log" work/oracle-dispatch.log
python3 -B "$p/register.py"
make verify catalogue-check
```

[run.sh](run.sh) copies the MIT [foundation type library](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/)
to work/, uses the [locked allocator-api2 build](../RE-007-risk-spot-clearinghouse-sequence/)
and makes three local model changes. It follows the [Oracle sequence
evidence](../RE-007-risk-oracle-sequence/) for declaration order and the
60.0 guard default, and limits visibility of unrelated exercise functions.
The type rlib exports the Oracle reader. [entry.rs](entry.rs) instantiates
from_slice with the same type, retaining standalone iterator methods.
The extra variant retains both EMA iterators, the spot map, the guard map
and the nested validator iterator. These build choices reproduce the
observed code. The original graph, iterator uses and private types remain
unknown. Rust 1.95.0, opt-level 3, 16 units, checked overflow, ThinLTO,
import limit 75. Final linker true. No probe or captured program executes.

## Evidence

All addresses are ELF virtual addresses with exclusive ends. The
[raw log](offline.log) records compiler versions, caller bytes, both
bodies, tables, CFI and LSDA, data checks and helper comparisons.
[records.json](records.json) pins the digest, body hashes, full symbol
names, relocation positions, types, addends and resolved symbol bases.

| Caller range | Direct calls | Oracle range | FDE | LSDA |
|---|---|---|---|---|
| 0x1beb080..0x1bf03eb | 0x1bebdc8, 0x1becdcc | 0x1b2a7f0..0x1b2dc0a | 0x109f764 | 0x1b8870 |
| 0x3274e70..0x327a352 | 0x3275723, 0x3276c53 | 0x31d2240..0x31d54df | 0x11d6e5c | 0x2a3df8 |

Both use slots 0x64e4118 and 0x64e4120 with RELATIVE destinations
0x33e5730 and 0x345b130. The sequence calls at +0x14de and +0x12fe
reach 0x1842f80 and 0x2fc9be0. The two ReferenceOracle targets are
[0x1b258c0](../RE-007-risk-reference-oracle-messagepack/) and 0x323a950.
Each is called twice. The two parent cleanup calls per reader reach
0x18a4100 and 0x302c6a0 respectively.

The arrays at 0x570e8c and 0x6d6ac0 each give ten distinct field
arms. The declaration order is pxs2, err_dur_guard, ror, msoe, lmpe,
psro, pmpo, pmep, mpcg, followed by an unknown-key arm. The verifier follows
the duplicate branch from each field table entry to the name and
duplicate-field template. The price fields pmpo and pmep share
0x1a389b0 in the first and 0x32d0920 in the second. The unknown
arms call 0x19ccaf0 and 0x31d5e50. Only pxs2 and ror recur for missing
fields. The expectation descriptors select `struct Oracle with 9 elements`.
Both readers use 0x459718 twice. Its f64 value 60.0 is also checked in
each relocatable object's constant pool. This comparison does not
establish time units independently.

## Implementation and comparison

The earlier unadjusted external model with retained guard and nested
iterators produced 12,979 bytes and 185 fields. The extra variant here
gives 12,959 and 177. The model and iterator set changed together.

| Start | Raw equal | Equal outside fields | PLT32 / PC32 / GOTPCREL | Call-site rows |
|---|---:|---:|---:|---:|
| 0x1b2a7f0 | 12625/13338 | 12594/12594 | 86 / 60 / 40 | 57 |
| 0x31d2240 | 12284/12959 | 12251/12251 | 81 / 60 / 36 | 51 |

[verify.py](verify.py) compares two object builds per variant. It requires
equal code, fields, frames, helper results and dispatch tables. Across
replays only generated symbol IDs vary, preserving their alias groups.
Only four-byte RELA operands are excluded from the outside counts.
All 26,297 bytes agree after S+A-P placement using observed destinations,
zero placeholders and checked addends. Each of 65 symbol names per reader
must bind consistently. Two tree drops share 0x2470760 in the first.
Two pairs share 0x392d960 and 0x392cb90 in the second. Each pair has
identical pre-link code and relocation lists. The parent hashes differ.

The dispatch tables at 0x57073c and 0x6d6370 have 225, 18, 225 and 10
entries each. All 956 PC32 records name the corresponding reader text
and land on instruction boundaries. All 3,824 table bytes agree after
placement. They receive no text credit. The CIE, personality, CFA
program, LSDA, call-site rows, types and filters agree. Both boundary
shifts, each text addend incremented independently and a low-bit flip
at every placed text and table position fail the corresponding check.

## Limits

32/38 and 33/38 direct helper symbols qualify outside their own fields.
These counts include the folded pairs. 416 and 313 shared references
agree. Four in each map reader at +0x1a3, +0x403, +0x7db and +0x7ed
resolve differently. 0x1b43630 uses 0x1889800 in place of 0x18a7b10.
0x335e990 uses 0x30110e0 in place of 0x3030230. These remain separate
addresses. The log lists all length and outside-byte misses, including
the field visitors, three first-reader tree drops, two second-reader
error drops and 0x323a950 at 9,507 vs 9,698 bytes. The comparison checks
selected target imports, slots, locations and Expected vtable entries.
Full data and vtable placement, transitive callees, original link layout
and runtime behavior remain open. Next test the enclosing 19-field
Clearinghouse readers with the corrected fee and daily-map order.
