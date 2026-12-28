# RE-015 #3921 — userFees reply reader at 0x297b000

The Rust reader matches **all 1,880 bytes** of Linux x86-64 node #115 at
`[0x297b000, 0x297b758)` after 22 ELF RELA placements. The frame description
entry at `.eh_frame+0x4b771c` gives both bounds. The node is read only as data.

| SHA-256 | Input or result |
| --- | --- |
| `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` | hl-node #115 |
| `d495319958a1fedfa0b7fecd5d46b0094acb1f5034fb76fa5ec36b3b6a46a7c2` | raw rustc reader |
| `8831098aaa77c5b520643ebe8f528831a055fac17562dbdc5c1908dea4e8a407` | placed reader and target window |

## Closing the 15-byte gap

The starting point was the MIT reader in
[RE-004 #3913](../RE-004-i3913-fees-open-bodies/README.md), case
`d2 i1 l2 c2 n4 z13`. Its 1,895-byte object had a reported 9/10 instruction
gap. Disassembling that object and the node isolates the following changes.
Offsets are relative to each reader's entry.

| Operation | Earlier object | Node and current build |
| --- | --- | --- |
| Link tag | Reload at `+0x3d4` or `+0x54b` into `r8d`, store `r8b` at `+0x688` | One reload into `eax` at `+0x675`, store `al` at `+0x67a` |
| Missing start date | Block at `+0x58c` after the staking loop, backward jump at `+0x59a` | Block at `+0x532` before the loop, forward exit to `+0x59a` |
| Cold paths | Date overflow at `+0x6d3`, missing token at `+0x6ee` | Missing token at `+0x6c4`, date overflow at `+0x6d3` |

The decisive source change was to pass the day and **number of days** to
[`l1::advance_days`](src/l1.rs) across the crate boundary. ThinLTO inlines
the signed `TimeDelta` addition into [the reader](src/reader.rs). The emitted
call passes 90 to Chrono's `add_days` via GOT slot `0x64e0aa0`. Using Chrono
`Days` also gave 1,880 bytes but encoded a 31-byte panic message. The node
uses the 34-byte `` `NaiveDate + TimeDelta` overflowed `` at `0x465a73` and a
location for Chrono line 1909. The helper is a reproducible source spelling.
The original crate structure remains unknown.

## Scope and checks

The inferred reader collects 15 dates oldest first, reads the user's rates
and optional trial, copies the link, converts quote escrow using token
precision, and scans staking tiers through equality. Trial dates use UTC
midnight milliseconds clamped at zero. Compile-time assertions tie the
field offsets to the loads and stores. The eight [tests](src/reader/tests.rs)
exercise both map representations, missing data, signed date boundaries,
unsigned escrow, tier selection, and both panic paths.

[compare.py](compare.py) checks the node digest and FDE, finds one complete
reader function in the saved objects, and requires the expected relocation
sites, kinds, symbol patterns and addends. The fixed destinations come from
the node's direct calls and RIP-relative references. For each record it
writes the signed 32-bit value `destination + addend - (0x297b000 + offset)`
into a copy of the object body. The destination is the symbol address,
PLT destination or GOT slot as appropriate. The verifier checks all seven
GOT targets in `.rela.dyn`, both target panic locations, and 2,122 bytes of
constants including the full powers-of-ten table.

The comparison includes every byte, including alignment, branches, cleanup
and relocated fields. The raw body differs at 84 bytes. Placement leaves
**0/1880** differences. Flipping the first call opcode and separately moving
its destination by one byte each produces **1/1880** differences, at
`+0x7b` and `+0x7c` respectively. See [offline.log](offline.log).

Only this reader is claimed. The two caller sites in `cached` keep its ABI
local. The daily volume producer, fee-state and referral callbacks and
schedule model provide call boundaries and fixtures. The map read is adapted
from `src/node115-base/src/l1_map.rs`. Callee bodies, local panic metadata,
unwind table equality and the full executable remain outside this claim.
No registry, ownership or acceptance gate changes. MIT.

## Reproduce offline

Run from this directory with plain rustc 1.95.0 on x86-64 Linux, Bash 4+,
Git, tar, Python 3 and a system linker for the tests. The script extracts
the eight vendored Rust source trees listed in [check.sh](check.sh) from
local Git objects at HEAD with network protocols disabled. A partial clone
needs those blobs locally. Build output goes under `TMPDIR`.

```sh
./check.sh /path/to/hl-node
sha256sum -c MANIFEST.sha256
```

The path can also come from `HL_NODE` or the repository's
`artifacts/node/115/hl-node`. The test harness uses the default allocator.
For the byte comparison, rustc uses the prefixed jemalloc bindings, opt-level
3, overflow checks, 16 codegen units, ThinLTO and saved objects. The linker
is set to `true` for this build. Only the Rust tests run.
