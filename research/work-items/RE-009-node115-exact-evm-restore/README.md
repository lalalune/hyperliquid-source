# RE-009 · Reopening the requested EVM height after a save

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

Does the mode-zero restore trust the save's path? What happens to the
reserved destination when the checkpoint cannot be found?
This extends [the EVM selector](../RE-011-evm-db-checkpoint-hashes-115/README.md)
through the [owned restore chain](../RE-009-node115-owned-evm-restore/README.md).
The [Rust reconstruction](probe.rs) consumes the reserved descriptor,
uses its [path](../../../src/node115-db/rocksdb-checkpoint/owned.rs) before
opening the hub and constructs the three hashed routes in [snapshot.rs](snapshot.rs).
It shares the [save implementation](../RE-009-node115-current-evm-snapshot/probe.rs)
with that packet's separate offline fixture.

## Control flow and ownership

* At 0x518d164 the slot 0x64e95a0 calls 0x3915d30. The wrapper later
  copies 0x1b20 bytes from that result. Its trailing four words are
  handled outside this reconstruction.
* The callee saves the RDX height and RCX descriptor. At 0x3915d57
  the path argument is absent. The returned String lives at rsp+0x80.
  The scan at 0x3915d6d uses the Arc at live+0x1b18, advanced past its
  two counters. The saved String survives the scan and is freed separately
  at 0x3915f26 or 0x3915ff9.
* At 0x3915df7 the loop compares the original height with the word at
  row+24. A first word equal to 1<<63 fails the second check. The stride
  is 32 bytes. The selected row moves to rsp+0x48. Rejected paths,
  later paths and the backing buffer all have distinct deallocation sites.
  The allocation sentinel is an internal representation, outside the
  range of ordinary path capacities.
* The Result and Option failure sites resolve to
  `l1/src/evm/evm_db.rs` at 91:14 and 94:14. They precede the 48-byte
  descriptor move at 0x3915e88. The scan error's Debug table at
  0x646eaf8 has size and alignment eight, drop at 0x38f5e80 and
  format at 0x1457040. The iterator cleanup at 0x3915fc7 frees remaining
  paths. Early unwind reaches 0x38fe5f0 for the unused descriptor.
* After [preflight](../RE-009-node115-evm-restore-preflight/README.md),
  ECX is cleared before the call at 0x3915ed5. The resulting descriptor
  feeds 0x38b3ad0 with no cache override. At 0x3915ef4 the original selected
  row accompanies the new hub into 0x38c2690. The post-transfer cleanup
  clears BL and skips the original descriptor drop.

## Comparison

[Records](records.json) and [object bytes](rebuilt.hex) retain complete
FDEs, live FUNCs, relocations and references. The [verifier](verify_exact.py)
checks all displacements against their destinations. Only the four bytes
of each object PC32, PLT32 or GOTPCREL field with addend −4 are masked.
Every byte is individually changed and rejected by comparison or operand
validation. Source locations differ and are recorded separately.

| #115 start | Bytes | Raw equal | Fields | Result |
| --- | ---: | ---: | ---: | --- |
| 0x3915d30 | 751 | 658 | 24 | Qualified exact-height caller |
| 0x3d65110 | 123 | 115 | 2 | Qualified iterator drop, already registered |
| 0x38f5e80 | 8 | 8 | 0 | Raw-equal drop glue for the error |

In exploratory builds a local cleanup function forwarded the descriptor
directly (698 bytes). Moving it across crates gave a GOT call (752).
The destination module in this binary preserves the stack move and
direct call. Helper sizes in the linked fixture remain different.
The save has 1,068 bytes against 1,073, scan 440 against 2,960,
preflight 728 against 657, copy 591 against 2,434, open 1,010 against
1,212, load 1,122 against 942 and descriptor drop 40 against 246.
The observations concern the caller. Even previously matched helpers
in other builds need separate evidence for this link.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, locked offline release, thin LTO, overflow
checks, two build directories. Use the same native archives and
[setup](../RE-009-node115-rocksdb-checkpoint-properties/README.md)
as the properties packet. The harness runs only the independent Rust
build, with GNU cp on a newly created private fixture.

```sh
bash research/work-items/RE-009-node115-exact-evm-restore/check.sh
```

Proof of change: Blocking the marker produced a scan failure with no
complete rows, then a selection failure once a different height was
available. Both preserved stale files. With heights 116, 115 and 114,
115 was reopened. The existing marker kept older shard bytes while the
save refreshed the JSON. An unreadable cache forced reconstruction from
the older restored database. A missing source directory and a real
copy-command failure both prevented the height write and allowed
immediate reacquisition. First saves at 0 and u64::MAX succeeded.

Runtime logs: [Offline controls and comparisons](validation.txt).
The harness catches the four expected panics. Synthetic single-owner
fixtures leave races, error formatting, historical compatibility,
native data identity and full component and ELF identity open.

## Correction (2026-12-17, review)

After merge ec8efcfac9, restore-copy reports a missing selected
`EvmState` directory as NotADirectory with the text
`copy_dir_with_options {row}/EvmState`. That is the #115 template at
0x438840 (`copy_dir_with_options ` and one argument), loaded at 0x1502b04
inside the source check of 0x15028f0..0x1502b78. The probe expected the
earlier Rust-only text `checkpoint EvmState directory unavailable`, so it
panicked at probe.rs:105 and check.sh failed. The probe now expects the
#115 text. The outcome of that control is unchanged: no height write, the
stale file is removed, the marker is kept and the lease is reacquired.
Separately, 439de00070 (removal retry) changed the recorded source size of
the preflight reference 0x38b3830 from 561 to 728 bytes; it is not a
compared body. The three comparisons and rebuilt.hex are unchanged. The
commit-by-commit reruns are in [validation.txt](validation.txt).
