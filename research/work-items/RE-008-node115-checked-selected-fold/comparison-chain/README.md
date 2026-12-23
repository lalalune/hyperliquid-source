# RE-008 #3926 · Both quorum folds and both tree iterators in one build

Consensus dependency on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2fbe341173b161355d9992ac3e058aefd1ae8ff1`. Static evidence.
MIT repository Rust with Rust alloc under MIT OR Apache-2.0.

## Reproduce

From the repository root with work/ present, Rust 1.95.0, GNU binutils
2.42 and Python 3.12.3, run

```sh
d=research/work-items/RE-008-node115-checked-selected-fold/comparison-chain
python3 "$d/replay.py" >work/compare3926.log
diff -u "$d/offline.log" work/compare3926.log
```

## Evidence

Change types: non-ui

Proof of change: The [three-body build](../selected-sum-linked/README.md)
inlined the row traversal. Its default comparison still measures 685 bytes.
With the same four codegen units and a ThinLTO import limit of 60 instructions,
the production modules now retain the row call at ELF VA 0x422e363 and
the selected sum at 0x422e290 together. The latter relocation names the
local section of the sum, checked at offset zero. The two calls within that
sum bind the distinct key iterator. The parent E8 at 0x3bcae73 anchors the
comparison. No assembly inputs or target execution.

| Full readelf FDE start | Raw equal | Equal outside fields | Resolved |
|---|---:|---:|---:|
| 0x422e280 | 380/387 | 379/379 | 387/387 |
| 0x43516d0 | 419/434 | 418/418 | 434/434 |
| 0x37c4430 | 516/532 | 516/516 | 532/532 |
| 0x37c5980 | 518/534 | 518/518 | 534/534 |
| 0x4553fd0 | 439/459 | 439/439 | 459/459 |

Runtime logs: [offline.log](offline.log) retains target and source hex,
FDE bounds, source hashes and all 19 four-byte signed relocation fields.
Each is evaluated as destination minus field VA minus four. No other masks.
The two Location records bind the pooled navigate.rs filename using its
section addend. The dynamic slots bind memcmp and the previously identified
unwrap_failed destination. Text offsets subtract 0x1000, Location offsets
subtract 0x2000 and the target filename uses its VA directly.

Test results: Two rustc rlib builds combined separately with ld -r agree.
Both quorum policy tests pass against this build, including the strict
threshold, overflow and wrapped and tree representations. Each entry and
each displacement rejects a bit flip. Substituting the key symbol for the
row call fails. Only host tests execute.

## Limits

Existing individual matches receive no duplicate registration. No gate
requested. Compiler provenance, final linker layout, panic and libc bodies,
exception tables and broader validator behavior remain open. Next recover
the 304-byte outer caller with the same comparison retained.
