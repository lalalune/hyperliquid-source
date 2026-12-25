# RE-011: storage write of the EVM journal

Task #3918, component `evm`. Linux x86-64 node #115 only: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what does `0x4326080`, called by the registered SSTORE instruction `0x4331150`, do? It writes one
storage word through the EVM journal and reports the old, present and new values.

| FDE | Bytes | Raw equal | Relocations | Other differences |
| --- | ---: | ---: | ---: | ---: |
| `0x4326080..0x4326356` | 726 | 710 | 4 | 0 |

This is dependency code: the window is registered under `evm` with dependency `vendored-crates` and adds
nothing to first-party coverage.

## Observed in the target

- Two direct calls reach it, `0x433124e` and `0x4331292`, both in `0x4331150`.
- It looks the account up in the map at journal +0x338 (`0x3ed7e80`). A missing account gives tag 2 at result
  +0x60 and error tag 0.
- If status bit 4 (+0x8c) is clear, it sets the bit and appends an entry with tag 2 and the address to the
  0x58-byte entries at +0x288. This happens before the slot is loaded, so it stays when the load is refused.
- The slot load goes through slot `0x64e6d98` to `0x433bcf0`, which is not matched. Its error becomes the same
  result as a missing account.
- If the new word differs from the present one, the present word is replaced and an entry with tag 8, the
  address, the key and the old word is appended. Equal words append nothing.
- The entry vector grows through slot `0x64e68e8` to `0x43bc980`.

## Inferred

- The names follow `JournalInner::sstore` of revm. No revm source is used or copied: the harness is a separate
  std-only model, so this does not prove a crate version.
- The journal starts at +0x270 of the host's journal, 0x18 before the entries. With the start at +0x288 two
  address computations swap.
- The slot load is defined in the same unit and does not write to the account handle: the body keeps using the
  address and the entry vector from before the call.
- Entry kinds other than tags 2 and 8, the use of the word at +0x2e0 and the place of the slot map in the
  account are assumptions. They do not affect the compared bytes.

## Build

rustc 1.95.0, `opt-level = 3`, overflow checks, ThinLTO, one codegen unit per crate, no dependencies.

```bash
python3 research/work-items/RE-011-node115-evm-journal-sstore/verify.py --rebuild
python3 -m unittest tests.test_evm_journal_sstore_115
```

## Checks and limits

- One complete `.eh_frame` FDE. Every byte outside relocations is equal.
- Three operands bind to three target addresses. Both slots are checked with their RELATIVE values, and the
  direct callers are found by a scan of `.text`.
- 320 executed cases of the source agree with a separate model in `harness/src/main.rs` (account missing or
  present, touched or not, four slot states, cold loads refused or not, each limb changed). No node code was
  executed.
- Seven negative controls are rejected.
- `find` and `load` are stand-ins: only their signatures and effect on the caller matter, and their bodies are
  not compared. Also not compared: unwind data and the final linked placement.
