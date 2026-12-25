# RE-008 #3926 · Quorum caller through both cursor specializations

Consensus dependency, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7c0babbb1e6398a1c29d689e8ef01db7b65c12db`. MIT replay and
reconstruction, Rust alloc under MIT OR Apache-2.0. Static observations.

## Reproduce

At repository root with work/ present, Rust 1.95.0, GNU binutils 2.42
and Python 3.12.3, run

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/outer-chain
python3 "$d/replay.py" >work/outer3926.log
diff -u "$d/offline.log" work/outer3926.log
```

## Evidence

Change types: non-ui

Proof of change: The [previous build](../comparison-chain/README.md)
checked an incoming E8 without comparing its containing caller. The
[earlier caller witness](../../RE-001-node115-foundation-quorum-caller/README.md)
emitted a 685-byte comparison. Here root.rs compiles that Rust caller,
including its explicit small and large iterator construction and copied
weight projection, alongside the repository L1Map. Four codegen units
give a 654-byte selected sum. Five with the same ThinLTO import limit
of 60 retain all six complete bodies in one rlib. These are experimental
compiler settings. The caller is an existing reconstruction variant.

| ELF VA, full FDE | Raw equal | Equal outside fields | Resolved |
|---|---:|---:|---:|
| 0x3bcad50 | 297/304 | 296/296 | 304/304 |
| 0x422e280 | 380/387 | 379/379 | 387/387 |
| 0x43516d0 | 419/434 | 418/418 | 434/434 |
| 0x37c4430 | 516/532 | 516/516 | 532/532 |
| 0x37c5980 | 518/534 | 518/518 | 534/534 |
| 0x4553fd0 | 439/459 | 439/439 | 459/459 |

Runtime logs: [offline.log](offline.log) contains the parent call at
0x36875bc, FDE records, both byte streams, source hashes and 21 signed
four-byte relocations. Only those fields use destination minus field VA
minus four. The E8 at 0x3bcae73 now names the actual compared symbol,
which calls the selected sum and the row iterator. The sum binds both
key advances and the deque search. Dynamic slots and both iterator
Location records are checked again. Text and Location file offsets
subtract 0x1000 and 0x2000 respectively. Filename VAs equal offsets.

The PC32 operand at 0x3bcae67 resolves to 0x6475bd8 under target placement.
Its pointee **differs**. The target points via RELATIVE to 0x449efc,
base/src/quorum_policy.rs line 72 column 9. The object names the included
caller.rs line 38 column 5. Neither record was rewritten.

Test results: Two independent rlibs yield identical ld -r objects.
All six entry and 21 displacement bit flips are rejected. Both existing
quorum tests pass against this variant, covering overflow, strict equality,
wrapped lookup and multilevel traversal. Only host tests ran.

## Remaining gaps

No duplicate registrations or gate request. This leaves the caller
Location mismatch, upstream parent body, unwind metadata, libc and panic
implementations and whole-program placement open. Next trace the inputs
from the parent at 0x36874e0 into the two iterator constructors.
