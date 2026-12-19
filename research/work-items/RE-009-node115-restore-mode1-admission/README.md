# RE-009: #115 mode-one restore admission after 0x44681e0 (no marker or sidecar rejection)

- Component ID: RE-009 storage and snapshots (issue #3910)
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: origin/main `810efb73c` when checked
- Claim status: observation for the extents, instruction facts, data, location and call
  inventories; inference for the role names (hub, load, save, EVM open), which come from
  the cited packets; unresolved items are listed below.
- Scope included and excluded: what the composer `0x434b9f0` does after the mode-one
  restore returns at `0x434bb54`. This covers the hub constructor `0x38b3ad0`, its EVM fold
  `0x37befd0`, the load `0x38c2690`, its save `0x38c2580` and the entry of the sidecar
  reader `0x422e730`. Excluded: the EVM open `0x4524660` itself, the three table
  constructors and their scan helpers, the reader's decode branches after `0x422e7f4`, the
  writer `0x422f030`, and what the composer's caller `0x3c2e860` does with the result.

## Reproduce

```sh
python3 -B research/work-items/RE-009-node115-restore-mode1-admission/verify.py
```

Python 3.12.3, Capstone 5.0.7. The script reuses the ELF reader and fact checker of
[restore publication](../RE-009-node115-restore-publication-staging/README.md), checks the
SHA-256 and never runs the binary. A plain run must reproduce [records.json](records.json)
byte for byte; `--write` regenerates it. It takes about 25 s. The log is in
[validation.txt](validation.txt).

## Evidence

Addresses are virtual. `.text` file offset = VA − 0x1000; `.rodata` VA = file offset. Every
extent is an exact FDE. Each fact is checked against every one-bit change of its bytes, all 8
bits of each byte. Only mutants that the shared checker of
[restore publication](../RE-009-node115-restore-publication-staging/README.md) proves
equivalent may pass, and a `slot` fact requires the near call `ff /2`.

### Observations

| Body (FDE) | Binary-backed behaviour |
| --- | --- |
| composer `0x434b9f0..0x434bd95` | `mov rsi, r13` (`0x434bb47`, the row), `mov ecx, 1` (`0x434bb4a`), `call 0x44681e0` (`0x434bb4f`). `h = 0x38b3ad0(rsp+0xd0, 0)` at `0x434bb5e` takes the restore's output. Slot `0x64e9528` → `0x38c2690` at `0x434bb73` gets `rsi = h`, `rdx = r13`, the row the restore received, and `ecx = 0`. |
| hub `0x38b3ad0..0x38b3f8c` | Shard kind byte 2 (EvmState) at `0x38b3b94`; one call of the fold `0x37befd0`, at `0x38b3be9`. |
| fold `0x37befd0..0x37bf11f` | `call 0x4524660` at `0x37bf00c`: the EVM open, `owned_db_home.rs:72` ([hub ownership](../RE-009-node115-db-hub-ownership/README.md)). |
| load `0x38c2690..0x38c2a3e` | The row's path from `[rdx+8]`/`[rdx+0x10]` (`0x38c26ea`, `0x38c26ee`). `{}/lt_hashes.json` (`0x44f3c9`: `c0 0f` + `/lt_hashes.json`) is formatted through slot `0x64df6e8` → `0x141e3a0` (`0x38c272a`). `call 0x422e730` at `0x38c2749` uses Location `l1/src/evm/evm_db.rs:189:67` (`0x646e818`). `cmp dword [rsp+0x930], 1` / `jne` at `0x38c274e`/`0x38c2756`. Tag 1: the option word at `rsp+0x2450` is zeroed and its `0x818` bytes copied to `rsp+0x3570` and `rsp+0x3d88`. The error is dropped through its vtable (`0x38c27a8`), then `jmp 0x38c2836`. Other tags: the gate `0x64f01d8` (`0x38c27af`) selects a diagnostic through slot `0x64df9f0` (`0x38c29b3`), and the parsed records are kept. Both paths reach the three router and constructor pairs (`0x38c284a`/`0x38c2867`, `0x38c287c`/`0x38c2899`, `0x38c28ae`/`0x38c28c8`) and the save `0x38c2580` at `0x38c292d`. |
| reader `0x422e730..0x422eab5` | The result pointer is kept in `rbx` (`0x422e74d`). Slot `0x64e0950` → `0x1500d20` (is_file) tests the sidecar path at `0x422e76e`. False → `missing file: {}` (`0x446b15`) through `0x141e3a0` and `0x43030c0`, then `jmp 0x422e915`. There the error is stored at `[rbx+8]` and tag 1 at `[rbx]` (`0x422e919`). |

Negative inventory (`calls` and `marker_references` in records.json): the direct branch
targets and RIP-relative references of the composer from `0x434bb54` on, the hub, the fold,
the load and the save include none of these: is_file `0x1500d20` (slot `0x64e0950`), is_dir
`0x1500a60` (slot `0x64e0928`), the marker writer `0x1505a50` (slot `0x64e09e0`) and the
typed-marker join `0x1696b90`. The reader's only is_file reference is the sidecar test. As
a positive control, the same scan over the restore `0x44681e0` finds all four. The scan
covers these bodies only, not their callees.

### Inferences

- After mode one, nothing in this chain consults the completion marker or rejects the
  restored state. A row restored without its typed marker, or with a directory there
  ([publication](../RE-009-node115-restore-publication-staging/README.md)), is opened and
  used at this step like a complete one. The marker acts only inside the restore.
- A missing, non-regular or unparsable `lt_hashes.json` in the selected row never rejects
  the state. All three hash records are then rebuilt from the opened database: the
  fallbacks pass 1,000,000 to one scan helper per table
  ([router callers](../RE-009-node115-db-router-callers/README.md)). A save follows, and its
  result is not checked ([checkpoint hashes](../RE-011-evm-db-checkpoint-hashes-115/README.md)).
  A parsed sidecar is taken without any comparison against the database.
- The sidecar is read from the selected source row, not from `{home}/EvmState`: `rdx` is
  `r13`, the row passed to the restore. This agrees with the
  [owned restore](../RE-009-node115-owned-evm-restore/README.md) reading of `0x38c26ea`.

### Unresolved

Which path `0x4524660` opens and how its errors surface here. The decode branches
after `0x422e7f4` (extension dispatch, `read_to_string` at `0x422e8ea`). The table scan
helpers. How the base field at `0x64f06c0 + 0x18` is set (still open; see the
publication packet).

## Implementation and comparison

The independent model is `load_or_rebuild` in
[cache.rs](../../../src/node115-db/checkpoint-hash/cache.rs). Any read or decode error
rebuilds all three records, a decoded file supplies all three, and the save status is
diagnostic only. That is the decision recorded here. No byte comparison is claimed. The
native reader tests is_file before reading. The model's caller passes the result of reading
the path instead. A directory fails either way and is rebuilt; the test
`directory_at_lt_hashes_json_is_rebuilt` in
[tests/cache.rs](../../../src/node115-db/checkpoint-hash/tests/cache.rs) checks this. A FIFO
would block a plain read, whereas the native reports `missing file`; `read_sidecar` in cache.rs
tests is_file first, and `fifo_at_lt_hashes_json_is_missing_without_blocking` checks the FIFO
case (see [sidecar reader](../RE-009-node115-sidecar-reader/README.md)).

## Results and limitations

- verify.py: 6/6 FDE extents and 45/45 instruction facts. The template, the message and
  the Location are checked. The 236 fact bytes give 1,888 one-bit mutants: 1,870 rejected
  and 18 equivalent (REX.B with a RIP-relative operand 3, REX.X without a SIB byte 11, REX.R
  without a register 2, direction bit with one register 2). The negative inventory found 0
  hits in 5 bodies, and the positive control 4 of 4 in the restore.
- Review correction (2026-12-17, from the review of the sidecar packet `41d3a7adec`): the
  earlier count (233 rejected, 3 REX.B) flipped only bit 0 of each byte. With all 8 bits, the
  old slot predicate also passed 5 far calls (`ff15` → `ff1d`) at `0x38c272a`, `0x38c29b3`,
  `0x422e76e`, `0x422e7dd` and `0x434bb73`. They are now rejected. No fact or other record
  changed.
- `cargo +1.95.0 test --offline --test cache` in src/node115-db/checkpoint-hash: 7 passed,
  including the directory case. A control that hands the model valid stale bytes instead
  of the failed read fails that test (no rebuild).
- No progress gate is requested. For mode one this settles the admission decision after
  the restore, but not byte identity, the open itself or the table rebuild.

Next question: where does the composer's row (`rdx` of `0x434b9f0`, from `0x3c2e860` at
`0x3c2ec16`) come from? Which scan selects it, and does that scan require the typed marker?
Answered in [mode-one row source](../RE-009-node115-restore-mode1-row-source/README.md): an
exact-height pick from the checkpoint scan, which needs either marker as a regular file. That
packet also traces the base field `0x64f06c0 + 0x18` to `STATIC_CONFIG.cham_dir`.
