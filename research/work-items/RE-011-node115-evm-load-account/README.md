# RE-011: account load of the EVM journal

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does the account loader `0x4323870` do, and what does the node's database add to it? The packet
`RE-002-i11389-revm-journal-loaders` calls it as `JournalInner::load_account_mut_optional`, but its own build of
the function has 1,596 bytes against 1,696 here.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x4323870..0x4323f10` | 1,696 | 1,582 | 29 | 0 |

This is dependency code: the window is registered under `evm` with dependency `vendored-crates` and adds
nothing to first-party coverage.

## Observed in the target

- No direct call reaches it. Two slots select it, `0x64e6d58` and `0x64ea6d0`.
- The account is looked up in the map at journal +0xc8 (`0x3ed7040`). A held account counts as cold if its
  transaction (+0x88) is not the journal's (+0x120) or status bit 0x10 (+0x8c) is set.
- A cold held account is warm after all if `0x5bdf8e0` finds its address. If not, and cold loads are to be
  skipped, the result is tag 2 at +0x38 and nothing changes. Otherwise bit 0x10 is cleared and the
  transaction set; with bit 0x40 the account is cleared (`0x43158c0`) and the bit dropped; the original
  record is renewed (`0x5c3c6c0`); bit 0x80 is dropped; and an entry with tag 0 and the address is appended. So
  the entry is appended even when the address was warm.
- An account that is not held is read from the table at +0x20 of the state database (`0x3d48970`). **A failed
  read is dropped and handled as a missing account.** Error tags 0 and 1 own nothing, 2 owns a thin box, and 3
  and up own text.
- A missing account becomes a record with zero balance and nonce, the Keccak-256 hash of the empty string, the
  shared empty code object, no slots and status 8. Its entry is appended only if the address is cold.

## Inferred

- The names follow revm and are descriptive. No revm source is used or copied: the harness is a separate model
  over std and the vendored foldhash 0.2.0, so this does not prove a crate version.
- The cold path of a held account is marked unlikely. Without the mark its block is not near the function end.
- The 4-byte field at +0x50 of an account record is a plain integer. As an `Option<u32>` it would hold the
  largest niche, and rustc would place the record before the slot map.
- The growth function of the entry vector is in the loader's codegen unit and the map entry function is not.
  `filler`, `status` and the second code object in the harness only reproduce this. They, and the unit count,
  are not claims about the node.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, three codegen units for the journal crate and one for
the others. The feature `node-allocator` selects allocation calls of the node's shape with undefined symbols; that
build is compared and never run.

```bash
python3 research/work-items/RE-011-node115-evm-load-account/verify.py --rebuild
python3 -m unittest tests.test_evm_load_account_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- The operands bind to 20 different targets. All are checked: slots with their RELATIVE values, the thread-local
  offset, and the contents of the two constants.
- 156 executed cases of the source agree with a separate model in `harness/src/main.rs` (account held or not,
  its transaction and status bits, address warm or not, cold loads skipped or not, seven database answers). No
  node code was executed.
- Eight negative controls are rejected.
- The callees are stand-ins. Only their signatures and effect on the caller matter, and their bodies are not
  compared. Also not compared: unwind data, the exception table and the final linked placement.
