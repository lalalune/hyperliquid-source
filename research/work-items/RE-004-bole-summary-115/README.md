# RE-004 #3908 · How are lending positions summed into account totals?

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree ac607d7e77. Static comparison of one 2,387-byte first-party
function at 0x2bbc750..0x2bbd0a3 and its copy 0x5494720..0x5495073. No gate
is requested.

## Reproduce

```sh
p=research/work-items/RE-004-bole-summary-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/replay.sh"
objdump -d -Mintel --start-address=0x2bbc750 --stop-address=0x2bbd0a3 artifacts/node/115/hl-node
```

`replay.sh` builds the [harness](harness) twice with rustc 1.95.0, runs its
Rust tests and reads the ELF as data. [replay.log](replay.log) is its stdout,
[records.json](records.json) the measurements and [bodies.bin](bodies.bin) the
unlinked rustc body. The harness has no registry dependency.
`python3 -B "$p/register.py"` and `make catalogue` register the entry.

## Observations

Addresses are ELF virtual addresses. RDI is a 56-byte result, RSI and RDX are
two maps, RCX is passed on to 0x434f790 as metadata and R8, R9 are an optional
64-bit key. A map whose first word is 0x8000000000000000 is a B-tree. Any
other first word is the capacity of a ring. Rows of the first map are 40 bytes
with the key in front, rows of the second 184 bytes.

For each row of the first map, in key order for a tree and ring order otherwise:

1. The key is looked up in the second map. A miss returns error 9.
2. The supplied amount (row +0x18) times the reserve word +0x78 is divided by
   1e14 and rounded down. The borrowed amount (row +0x08) times reserve +0x58
   is divided by 1e14 and rounded up. A quotient above 64 bits is error 3.
   A zero amount with a nonzero quotient would be error 2.
3. Each amount is valued by 0x434f790 at the price in reserve +0x10, up for
   the borrowed side only. An empty result is error 7.
4. The borrowed value is added to result word 0. The supplied value is added
   to word 1 if the reserve holds a fraction (tag +0, value +8), otherwise to
   word 5. Then the loop turns to the other side.
5. If the reserve holds a fraction `l` and the key is not the optional
   argument, the supplied amount is scaled by three fractions, valued rounded
   down and added to words 2, 3 and 4. The fractions are `l`, then `(l+1)/2`,
   then `(l+2)/3` for `l` of at least one half. Below one half the last two are
   `2l/(1+l)` and `3l/(1+2l)`. One is 1e14.

All six sums saturate. An overflow first reports code 0 with the location
l1/src/qtys/mod.rs line 833 column 1. Row words +0x00 and +0x10, which the
[backstop packet](../RE-010-node115-backstop-withdrawal/README.md) also carries,
are not read here.

Two consequences follow. The optional key removes a token from the three
collateral sums only. Its supplied and borrowed values stay in words 0 and 1.
And the last two fractions are not continuous at one half. `2l/(1+l)` tends to
2/3 there and `(l+1)/2` starts at 3/4.

## Reconstruction and comparison

[state.rs](harness/bole/src/state.rs) holds the function. Type, field and error
names are inferred. The body has the target's 560 instructions. Outside the 27
four-byte relocation fields all 2,279 bytes are equal, 2,280 of 2,387 raw. With
the destinations in [verify.py](verify.py) placed, every byte of both target
copies is reproduced. The CFI program is identical and neither has an LSDA. Of
16 functions of this size only these two match.

The build uses optimization level 3, checked overflow, thin LTO and 16 codegen
units (8 give the same body). It also lowers LLVM's cross-module import limit
from 100 to 70. That is a build device and not a claim about the node. With the
default limit this small workspace imports the map iterator and search and
emits 3,163 bytes. `company.rs` adds users of the shared map helpers for the
same reason.

| Callee | Target |
| --- | --- |
| Tree iterator step | 0x2388380 (copy 0x513f0b0) |
| Tree search | 0x35bf460 |
| Ring binary search | 0x4556410 |
| Valuation, GOT 0x64e71b8 | 0x434f790 |
| Overflow report, GOT 0x64e4ea8 | 0x4524e40 |
| 128-bit division, GOT 0x64dfaf8 | 0x63efec0 |

All six were registered before by other packets and get no credit here.

## Controls and gaps

The comparison rejects each single-byte change of the target and each
one-byte shift of a destination. Writing the exclusion test as
`skip == Some(token)` instead of `Some(token) == skip` gives a body of equal
length that differs at 0x2bbcb3b (operand order of one `cmp`), and an array
iterator in place of the index loop gives 2,586 bytes. Eight Rust tests
cover both map forms, both fraction branches and their boundary, the plain
sum, the excluded key, both roundings and errors 3, 7 and 9. They test the
model, not the target.

The location constant in the harness names its own file, so the data behind
the five location operands is not reproduced. Error 2 cannot be reached with
these inputs. The caller 0x2bba100 and the specialised form
0x369d2c0 without the optional key remain open. The meaning of the names is
unproved. Only 0x2bbc750 is registered. The copy is left to the copy pass.


## Review fix, 2026-12-23 (assets lead)

`tools/panic_locations_115.py` found that 0x2bbc750 loads the panic Location
`l1/src/qtys/mod.rs:833:1` (the node generates its amount operators with one
macro per line) while the harness put the overflow call in `base/src/lib.rs`.
The crate directory is now `harness/l1` (crate name unchanged) and `Usd`'s
`AddAssign` and `add` come from a macro invoked at
`harness/l1/src/qtys/mod.rs` line 833, column 1. The bodies are unchanged:
`bodies.bin` is byte-identical and `verify.py` passed its bodies check before the
rewrite. `records.json` changed only in symbol hashes (the crate path is part
of cargo's metadata hash). `replay.log` is the new stdout of `replay.sh --write`;
after the change `tools/panic_locations_115.py` reports 1 first-party Location,
0 without harness code.
