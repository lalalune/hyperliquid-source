# RE-001 #3929 · Book client order ID tracker writers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. Reference 9cff7675d4. Six previously unattributed s3 FDEs
belong to orderbook. No gate change.

## Observed paths

ELF virtual addresses with exclusive ends. The raw blocks, object
relocations, target operands, bytes, mismatches and unwind records
are in census.json. The caller column lists direct calls.

| Writer | Extent | Caller | Raw | Stable |
|---|---|---|---|---|
| Trackers borrowed | 0x4d7d990..0x4d7da6e | 0x5913f3a, 0x5914faa | 206/222 | 202/202 |
| Trackers owned | 0x4d7da70..0x4d7dbce | 0x5914512, 0x5914c12 | 338/350 | 334/334 |
| Tracker borrowed | 0x4d7de30..0x4d7df5d | 0x52d873a | 275/301 | 269/269 |
| Tracker owned | 0x4d7e250..0x4d7e41c | 0x531a0a8 | 439/460 | 432/432 |
| Pretty JSON Trackers | 0x4d7dbd0..0x4d7de2f | 0x59141c7, 0x59148b7 | 550/607 | 543/543 |
| Pretty JSON Tracker | 0x4d7df60..0x4d7e24c | 0x5033aed | 678/748 | 668/668 |

The first four rows serialize MessagePack. The four Book writers were placed in RE-006-i3915-book-link. The
wave 3 Book probe left the cloid_tracker writer as an external
boundary with a placeholder payload. Both borrowed parents use
cloid_tracker at 0x937c56 and pass +0x38. Both owned parents store
the same key inline with two overlapping eight-byte stores. The two
outer routines each serialize one field named user_trackers. Their
sequence collectors are 0x52d8470 and 0x529fc80. Both reach the pair
writer 0x5319f70 that calls the owned per-user writer. The borrowed
collector also calls the borrowed per-user writer directly.

The outer collectors step 0xa0 bytes and take the address at +0x88.
The borrowed key helper at 0x531fe80 passes length 20 with trim zero
to the hex converter. Each per-user writer emits o and c with map
addresses separated by 0x38. The borrowed collectors at 0x52d36a0
and 0x52ba3e0 step 0x20. The former calls 0x531f560 for an unsigned
word then 0x53210d0 for a 16-byte hex value. The latter calls them
in reverse order. The owned forms use 0x52dea10 and 0x52ec2a0.

The pretty JSON parents at 0x5914090 and 0x5914780 use the same
cloid_tracker literal and +0x38. Their writer calls 0x5033800 which
calls the per-user writer at 0x5033aed. Both writers call 0x510d230
for the keys and load memcpy from the GLOB_DAT slot at 0x64df508.
The three panic records resolve to serde_json/src/ser.rs at lines
664, 2022 and 2032. File prefixes differ. The comparator checks
the file suffix, line and column, the unreachable message, and the
RELATIVE slot destinations. Panic implementations remain open.

## Inference and controls

The model uses serde derives over IndexMap sequences. It interprets
o as order ID to client order ID and c as the inverse. The hasher
choices are layout hypotheses. Using the same zero-sized builder for
all maps also matched the two borrowed writers but produced stride
0x90 in the outer collector. Using RandomState for c and user_trackers
reproduces stride 0xa0 and address offset 0x88. No original hasher,
update semantics or invariant on the two maps follows from the writers.

The probe uses the MIT fallible buffer and address adapter from
RE-001-node115-state-reply-fields. The candidate object bytes come
from two clean Rust builds. A default inline threshold produced
524 and 605 bytes for the JSON writers with serialize_entry outlined.
Raising the crate inline threshold to 450 gave the observed key calls.
This is a build hypothesis. All six distinct bodies are
relocation-qualified with 2486/2688 raw bytes and 2448/2448 stable
bytes equal. None is raw-equal. The only masks are 38 PLT32 calls,
14 PC32 data references and eight GOTPCREL fields, each four bytes with addend -4.
The comparator checks every destination, referenced key and helper
role. Flipping one bit in turn at each stable byte breaks the match.
Changing each displacement survives normalization and fails destination
equality. CIE and CFA match, none has LSDA, and shortening each frame
fails. No vtable calls in the selected bodies.

The reserve helper at 0x5963a10 agrees outside relocations. The two
735-byte length writers differ, as does write_str (1391 versus 1201).
Source/target lengths for outer collect_seq are 1187/1402 and 1038/809,
for borrowed o and c 1210/1149 and 1137/1149, and for owned o and c
1012/761 and 1054/778. JSON serialize_key differs (1046/520), as do
the JSON outer and inner collectors (2034/1653, 1944/1749, 1975/1733). The tracker writers qualify independently of those
open helpers. No helper credit, linked-image equivalence or complete
orderbook identity claim. Next compare the outer collectors.

## Reproduce

Linux x86-64, Rust/Cargo 1.95.0, Python 3.12.3, Capstone 5.0.7.
The probe uses indexmap 2.14.2, impl-serde 0.4.0, rmp-serde 1.3.0,
serde_json 1.0.154, serde 1.0.229, opt-level 3, overflow checks, ThinLTO, 16 codegen
units and saved objects. The comparator reuses the ELF reader from
RE-002-node115-json-l1map-pair-seq. No executable is run.

```sh
p=research/work-items/RE-001-node115-cloid-tracker-writers
python3 -B "$p/census.py" work/book-tracker-clean --build
python3 -B "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation adds --write to the census and --register to
the registrar before make catalogue.
