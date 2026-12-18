# RE-001 #3906 · Governance vote cleanup at 0x3b638e0

Foundation, rust-core dependency. Static Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 46381636e5. Can the [vote action model](../RE-001-node115-alt-vote-ordering/)
explain this longer destructor and its entire dispatch table? The
[map build](../RE-001-node115-alt-vote-maps/) covered other instances
of 763 and 779 bytes. This packet registers only the 811-byte extent.

## Observations

Two 1,039-byte callers at 0x3aa8880 and 0x3aa8c90 each pass rsp+144.
Replay checks their FDEs and both call pairs at 0x3aa8c45/0x3aa8c6d
and 0x3aa9055/0x3aa907d. The callee subtracts 20 from the first word,
selects 77 on unsigned underflow, and skips dispatch above 109.
The 110 signed offsets at 0x7ae248 are relative to the table base.
They select 31 distinct instruction boundaries in the body.

Indices 64 through 68 reach +0x3c, separate from 54 and 101 at +0x76.
Index 94 reaches +0x229, checks the word at +8 against
0x8000000000000014 and bypasses the jump to 0x3b64930 on equality.
Index 80 reaches +0x261 with separate release tests at +24 and +48.
The two paths to the same map cleanup at 0x3b61020 include the unwind
call at 0x3b63bf8.

## Inference and comparison

[global.rs](global.rs) uses the repository's typed 240-byte
VoteGlobalAction, validator action and L1Map. The 94 arm corresponds
to an optional validator action. The extra monomorphizations retain
drop glue for optional unvalidated string and decimal values. Omitting
both produces a 779-byte negative control at the same four codegen
units. This distinguishes compiler contexts. The destructor alone
does not establish wire semantics, original names or crate structure.

| ELF range, exclusive end | FDE | Raw equal | Equal outside RELA | Switch table |
|---|---|---:|---:|---:|
| 0x3b638e0..0x3b63c0b | 0x123c02c | 693/811 | 683/683 | 440/440 placed |

Two fresh builds agree. [bodies.bin](bodies.bin) retains the complete
symbol. [census.json](census.json) retains raw bytes, calls, table,
helpers, unwind and control. Only the 32 disjoint four-byte compiler
fields with addend -4 are excluded from code comparison. Each symbol,
destination, GOT slot and the resume import are checked. Every table
entry comes from its own PC32 relocation into the source text section.
The relocation addend minus the entry offset gives the case offset
within the routine. Replay checks all placed bytes and rejects changing
any case to another valid block. No switch bytes enter the code count.
A bit flip at every code byte, shifted start and both length changes
are rejected. Both 312-byte FDEs agree on range, augmentation and CFI.
Replay verifies both object relocations and all 40 bytes of the
exception table. The CIE distances and placed pointers are excluded.

Of 22 distinct local helpers, 14 have matching extents and equal bytes
outside their own fields. Eight miss, including 0x3930d60 at equal
length. The helper comparison is a diagnostic only. Transitive
operands, helper switches and unwind, allocator and panic bodies,
additional data and vtables, linked placement and whole ELF remain
open. No helper, duplicate, first-party or acceptance credit.

## Reproduce

Run from the checkout root with fresh directories. [build.sh](build.sh)
uses Rust 1.95.0, ThinLTO, overflow checks, v0 symbols, the repository
allocator shim and the base types rlib. The linker is true. Neither
probe nor node runs. [offline.log](offline.log) records versions and hashes.

```sh
p=research/work-items/RE-001-global-vote-3b638e0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" global-vote-a
bash "$p/build.sh" global-vote-b
python3 -B "$p/census.py" work/global-vote-a work/global-vote-b
for pair in '3aa8880 3aa8c8f' '3aa8c90 3aa909f' '3b638e0 3b63c0b'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
objdump -s --start-address=0x7ae248 --stop-address=0x7ae400 artifacts/node/115/hl-node
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Add `--write` to the census command to regenerate retained comparisons.
Initial registration uses `python3 -B "$p/register.py"` and `make catalogue`.
