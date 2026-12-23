# RE-008 #3926 selected sum and both direct callees in one Rust build

Consensus dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2cf2080ba744ff67215e650b34be837da79db7bc`. MIT replay and repository
Rust, Rust alloc MIT OR Apache-2.0. Static observations only.

## Reproduce

Run at the repo root with Rust 1.95.0, GNU binutils 2.42 and Python 3.12.3.

```sh
q=research/work-items/RE-008-node115-checked-selected-fold/selected-sum-linked
python3 "$q/replay.py" >work/sum.log
diff -u "$q/offline.log" work/sum.log
```

The script reuses [object readers](../paired-iterator-relocations/replay.py)
and the [production module root](../../RE-001-node115-foundation-quorum-caller/modules.rs).
It builds two rlibs with rustc --edition=2024 -O -Coverflow-checks=yes
-Crelocation-model=pie -Ccodegen-units=4 and a control with 16 units.
It combines all emitted objects per build using GNU ld -r. Only the new host
Rust tests run. File coordinates for these original ELF VAs use .text minus
0x1000, .data.rel.ro minus 0x2000 and .rodata unchanged.

## Evidence

Change types: non-ui

Proof of change: The [separate comparison](../../RE-001-node115-foundation-quorum-caller/README.md)
had a 502-byte key iterator. The control reproduces that gap. Four units
retain both concrete selected_sum calls to the same 534-byte map iterator
symbol even with the 532-byte row specialization present. The other direct
call binds to the same object's 459-byte deque search. Each instruction
body spans its entire readelf -wf FDE.

| VA | Raw equal | Outside relocation fields | Resolved |
|---|---:|---:|---:|
| 0x43516d0 | 419/434 | 418/418 | 434/434 |
| 0x37c5980 | 518/534 | 518/518 | 534/534 |
| 0x4553fd0 | 439/459 | 439/439 | 459/459 |

Runtime logs: [offline.log](offline.log) records both-build identity, source
hashes, target and object hex, the incoming E8 at 0x422e290, and all
13 signed four-byte fields evaluated as destination minus field VA minus
four. Six bind memcmp via GLOB_DAT, two bind unwrap_failed via a RELATIVE
slot and two reference matching 24-byte Location records with the same
95-byte navigate.rs filename. No other normalization. See the
[fold disassembly](../../RE-001-node115-weighted-comparison/first_fold.objdump.txt)
for skip-on-miss and carry exit at 0x435171c.

Test results: Both existing quorum_policy tests linked against this rlib
pass, including wrapped and tree lookup, strict threshold and overflow.
The comparison rejects a bit flip in each entry and each displacement.
Base make doctor reported analysis ready. Base make verify stopped at a
packet digest mismatch for src/node115-agent-erase-state/nonce.rs.

No new registration or gate. The caller still inlines row traversal
(685 versus 387 bytes). Original compiler settings, linked ELF placement,
external function implementations and validator semantics remain open.
Next separate row traversal from the comparison while preserving this fold.
