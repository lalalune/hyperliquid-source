# RE-004 #3908 · Token and outcome display names

Component `assets`. One complete 331-byte function at ELF VAs
`[0x421b2e0,0x421b42b)` in Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

## Scope

The [snapshot study](../RE-007-node115-new23-risk-517-proof/) described
the name helper and left it without a registered compiled window.
The [balance study](../RE-004-i3908-b17-balance-row-and-token-extras/)
matched a different caller using the same lookup. This probe reuses
that study's saturating addition idiom and the sized allocator pattern
from the [collector](../RE-001-i3906-btree-key-collector/probe.rs).

Both calls at `0x2348591` and `0x234886c` dispatch through slot
`0x64e5050`. The callee passes the table at +0x48 and a key to the
lookup at `0x3c087b0`. Its result buffer has a tag at +8.

* For tags 0 and 1, multiply the first word by ten, then add the tag.
  Both operations saturate at u64::MAX. The compiler emits the two
  conditional moves at +0x4b and +0x4f. The template at `0x430b45`
  prefixes the decimal display with a plus sign.
* For the remaining tags, key zero returns an owned `USDC` string.
  Other keys index the vector with pointer and length at +0x20 and
  +0x28. Each row has stride 0x158 and name pointer and length at
  +0x38 and +0x40. Empty names bypass allocation. Missing rows call
  the unwrap failure helper.

The relative path and panic coordinates were deliberately preserved
in [the model](l1/src/spot_meta.rs). The replay checks the compiler's
location record, its path relocation and the linked data at `0x64768d8`
against `l1/src/spot_meta.rs` line 119 column 33. The lookup declaration
models the observed tag layout. Its implementation and payload types,
the other table fields and the original spelling of this function
remain outside the claim.

## Compilation and placement

An explicit empty-table guard yields the same missing-row result as
direct indexing with `get`. LLVM folds the guard into the unsigned
bounds check. Removing it changes the ordering of two cold blocks.
The 331-byte control puts the multiply-overflow block at +276 instead
of +289. Its panic location field moves from +279 to +291. The first
fixed differences are branch displacements at +61 and +144.

The positive object matches 287/331 bytes raw and 287/287 outside
the eleven four-byte RELA fields. Two PC32 references select the
format and location records. Nine GOTPCREL fields reference the lookup,
formatting, allocation, copy and failure helpers. The replay checks
the GLOB_DAT symbol for `memcpy` and all local slot destinations.
Only the compiler's zero displacement fields change. Each receives
the symbol or slot address minus four minus the field address.
The placed result matches 331/331 bytes. The CIE and function range
agree. The object CFA program equals the linked program followed
by exactly four DW_CFA_nop bytes. Neither has an LSDA.

## Reproduction

Run from the repository root with Python 3, Rust 1.95.0 and the
x86_64-unknown-linux-gnu standard library installed.

```sh
d=research/work-items/RE-004-i3908-spot-token-name
python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
python3 -B -m unittest discover -s tests -p test_spot_token_name_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two clean builds must agree before the script recompiles the negative
control. Add `--write` to regenerate records.json and placed.bin. The
unit tests use archived compiler records. No target or probe executes.
