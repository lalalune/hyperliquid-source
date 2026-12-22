# RE-001 #3929 · Exchange account classes and their valuation calls

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses and exclusive ends. Source base 34a84aa3ca,
with [guard](../RE-001-node115-l1-bole-delta/) and
[update](../RE-001-node115-l1-bole-update/) packets. Can one Rust
classifier explain all three spot checks, and how many separate
exchange bodies does this path reach?

## Observations

[check.py](check.py) checks the full FDEs and scans .text for E8/E9
references to each start. It decodes each containing caller FDE from
its start. All 53 hits are calls, across 34 distinct caller starts.
No RELATIVE slot targets these 13 starts. [windows.json](windows.json)
has each caller digest, instruction sequence and site, all member
extents, and the destination of every E8 and RIP field. Groups agree
in all bytes outside those decoded four-byte fields. This comparison
between target copies helps identify families. It gives no Rust credit.

| Inferred role | Starts | Bytes each | E8 sites into each | Fields each |
| --- | --- | ---: | --- | ---: |
| Class | 0x2bbbb40, 0x5493020 | 86 | 1, 2 | 1 |
| Account | 0x2bbc750, 0x5494720 | 2387 | 9, 14 | 27 |
| Spot check | 0x2bb2ec0, 0x547d430, 0x547d910 | 1247 | 2, 2, 2 | 19 |
| Amount | 0x2bba100, 0x548f430 | 3191 | 4, 5 | 31 |
| Two additional lookups | 0x2bbbba0, 0x5493080 | 2989 | 3, 3 | 30 |
| One additional lookup | 0x2bbd0b0, 0x5493c30 | 2794 | 3, 3 | 32 |

The spot functions load spot_meta.rs 590:25 and call through
0x64e6498 to 0x369a210. They pass RAX, RBP and R15 to the classifier
at 0x2bb30bf, 0x547d62f and 0x547db0f. Each tests AL bit zero
and stores DL at output +8 with tag 3 on error. The rel32 at +512
selects the classifier, +641 the amount body. The latter calls
the corresponding account body twice. Its two RIP references at
+917 and +1122 name the same table, 0x60921c or 0x92656c. The
first four signed entries relative to table base resolve to instruction
starts at function offsets 0x46f, 0xbdc, 0x580 and 0x5c6 in both.
No claim about later entries.

The last four bodies have three calls each from the guard packet's
0x2bb7270, 0x55defd0, 0x2c62820 and 0x55e16d0 respectively.
They share both reserve searches with the account pair, a 40-byte
row iterator, six calls via 0x64e71b8 to the conversion, six calls
via 0x64e4ea8 to 0x4524e40, and qtys/mod.rs 833:1. Each side of the
family uses its own Location and iterator. The counts of references
to 0x24cb0a0 or 0x57f3ba0 distinguish the two groups. See
[RE-006 family callers](../RE-006-node115-family-callers/),
[spot borrow](../RE-010-node115-exchange-spot-borrow/) and
[backstop withdrawal](../RE-010-node115-backstop-withdrawal/).
This combined call and data evidence supports provisional exchange
ownership even where risk or dispatch is the first upstream root.
The generic container bodies, shared quantity Locations and token
conversion are separate from the first-party valuation operations.

## Rust comparison

[account.rs](account.rs) uses the repository MIT L1Map iterator,
RE-010 leg probe and arithmetic, claim-settlement metadata conversion
and a reporting counter. Names, the unused reserve tail and the
summary type are inferred. [build.sh](build.sh) retains both
Option cases and additional map users. Four codegen units and
LLVM import limit 50 keep the two tree calls out of line. These
are probe settings. One codegen unit with the default import limit
inlined both and produced a 3180-byte private valuation in exploration.

The classifier calls with R8D zero. On failure it returns the byte
at +1. On success it compares debt at +8 against the three weighted
values in descending offset order +40, +32, +24. Strict unsigned
excess gives classes 0, 1 and 2 respectively, otherwise 3. Both
[compiled comparisons](offline.log) give 84/86 raw, 82/82 outside
the sole PLT32 field at +20, addend -4. Placing that field at each
target's observed account address reproduces all 86 bytes. The same
unlinked Rust body is stored once. Each 24-byte CIE and 36-byte FDE
agrees after placing the FDE's CIE distance and initial PC. No LSDA.
All single-byte flips, short and long extents, swapped linked calls,
renamed callee and three independently compiled equality-boundary
changes are rejected for each copy.

The private valuation **fails** at both addresses, 2440 versus 2387
bytes. No aligned credit. The compiler emits five conversion and five
reporting sites versus six each. The target splits the borrow path
at 0x2bbca60 according to the supply destination. The direct call
field placement above does not resolve this discrepancy. Five callees
are checked from the same two builds without new registrations.

| Destination | Role | Raw equal | Outside relocations |
| --- | --- | ---: | ---: |
| 0x35bf460 | tree search | 146/146 | 146/146 |
| 0x4556410 | ring search | 308/308 | 308/308 |
| 0x2388380, 0x513f0b0 | tree next, each | 532/548 | 532/532 |
| 0x434f790 | token conversion | 349/369 | 349/349 |

The helper records list every PC32 Location and GOTPCREL slot.
Target Locations and both iterator line/column pairs are checked.
The conversion uses different probe source Locations. Target data
and the reporting backend are not reproduced.

## Inventory and limitations

[inventory.py](inventory.py) reruns the guard snapshot 5b75fa47b9
with [15 additions](additions.tsv), including the two update failures.
It checks target digests, registration exclusions and extent overlap.
The export has one member per distinct start, including separately
called copies. The comparison column includes failed attempts.
[inventory.log](inventory.log) pins the full member and residual exports.

| Proposed scope | Members | Compared | Failed within compared | Open |
| --- | ---: | ---: | ---: | ---: |
| action-wire | 4165 | 4154 | 1 | 11 |
| action-dispatch | 717 | 666 | 0 | 51 |
| exchange | 918 | 893 | 7 | 25 |
| orderbook | 1316 | 1310 | 28 | 6 |
| risk | 906 | 901 | 25 | 5 |
| assets | 831 | 823 | 4 | 8 |
| fees | 422 | 422 | 6 | 0 |
| vaults | 260 | 260 | 0 | 0 |
| Union | 9535 | 9429 | 71 | 106 |

2,465 raw, 6,893 relocation-only, 13 aligned differences and 58
extent mismatches. The broader caller, pointer, vtable, Location
and vendor walk still leaves 2,814 unresolved starts. Other indirect
callers, ownership, integration, unwind outside the classifier and
behavior remain open. No gate change. Next isolate the split borrow
paths and the order of the three weighted additions.

## Replay

Static only from the root, Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and the snapshot in Git history.
Use fresh output paths. Append --register to check.py for registration
followed by make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-l1-bole-value
bash "$p/build.sh" work/value83-a
bash "$p/build.sh" work/value83-b
python3 "$p/check.py" work/value83-a work/value83-b >work/value83.log
cmp "$p/offline.log" work/value83.log
python3 "$p/inventory.py" --export work/value83-live >work/value83-inventory.log
cmp "$p/inventory.log" work/value83-inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check reproduce
```
