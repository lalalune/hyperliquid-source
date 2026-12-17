# RE-009 #3910 storage checkpoint growth and overflow

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8220acc29091cea0b2e419e60f9962a7479e9a91. Linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: ../scan-ownership left the allocation behind the accepted
vector unresolved. The compiler call from discovery::scan now reaches
grow_one and finish_grow in one ThinLTO object. Without the allocator
build the previous probe produced a 175-byte finish_grow against 233.
The shared layout probe retains both stride and alignment, including an
over-aligned input. These extra types are build controls only.

0x4469389 selects 0x43bbe20. At 0x43bbe55 the arguments include old
capacity, old pointer, max(4, twice capacity), alignment 8 and stride 32.
At 0x43bd564 multiply overflow or product above 2^63 minus alignment
takes the error with zero at +8. For accepted rows the first allocation
is 128 bytes, so the comparisons against 17 and byte size at 0x43bd5d8
select malloc. Subsequent growth selects realloc at 0x43bd5cb.
The other two slots handle extended alignment. A null return writes
alignment at +8 and size at +16 with tag one. The caller forwards
these to handle_error. No allocation failure was forced.

Test results: Two builds each scan an incomplete directory then 1..33
completed heights. Requests for 2^58 and 2^59 total elements distinguish
the signed layout limit from multiplication overflow by input. Both
must fail while preserving base, capacity and all heights. try_reserve_exact
is a safe Rust control for these sizes. It does not establish that normal
checkpoint counts can reach the error branch.

Runtime logs: offline.log contains both fixture runs, decoded target bytes,
allocator FDE hashes, tool versions and raw comparisons. Only rebuilt code
executes against temporary directories.

## Reproduce

From root with cached packages, locked scan diagnostic dependencies and
Python Capstone. The script stages the existing locked Cargo inputs under
work and compares rustc 1.95.0 saved pre-link objects.

```sh
q=research/work-items/RE-009-node115-retention-row-count/scan-growth
w=$(mktemp -d work/growth.XXXXXXXX)
bash "$q/run.sh" "$w" > "$w/result"
cmp "$q/offline.log" "$w/result"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

records.json offsets are decoded bytes in compiler.hex. The registered
rust-alloc bodies match 94/100 and 217/233 raw, 92/92 and 217/217
outside six checked four-byte operands. 333 mutations and two truncations
rejected. No additional registry bytes or gate. Allocator symbol bindings
follow the compiler references and target slots. No jemalloc body or full
scan equivalence claimed. Next trace the rejected-reference vector through
the no-complete diagnostic and its destruction.
