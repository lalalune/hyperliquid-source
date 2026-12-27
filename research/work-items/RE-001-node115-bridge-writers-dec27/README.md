# RE-001 · #3917 · Three bridge writers from disjoint peers

Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `3a2ab957b183a2955a8848616ff36a956d078d9c`, component `bridge`.
Static comparison only. No execution of captured code.

**All 46 operands can be predicted without reading any of the three bodies as a witness.**
The [scope audit](../RE-001-node115-identity-gate-scopes/missing.tsv) describes
the original unplaced sections. The live registry already points to
[bridge-row-placement](../RE-001-i3917-bridge-row-placement/README.md) for
three exact bodies under foundation / vendored-crates. That proof used 37
external operands and nine observations of the tested bodies themselves.
This replay replaces the witness sets for all three. The resulting bytes are
identical to the registered placements. Additional registry coverage is zero.

| Start | Bytes | Original equal | Predicted equal | Fields | Prior same-body offsets |
| --- | ---: | ---: | ---: | ---: | --- |
| `0x5afcc70` | 402 | 355 | 402 | 13 | 81, 212 |
| `0x5afd6b0` | 402 | 355 | 402 | 13 | 212, 228 |
| `0x44d46b0` | 770 | 696 | 770 | 20 | 87, 222, 304, 747, 760 |
| Total | 1,574 | 1,406 | 1,574 | 46 | 9 |

## Inputs and reproduction

From the tree root with Python 3.12.14, Capstone 5.0.7 (x86-64, Intel,
detail enabled) and pyelftools 0.33, run the following offline.

```sh
ROOT="$PWD"
P=research/work-items/RE-001-node115-bridge-writers-dec27
python3 -B "$P/verify.py" --root "$ROOT"
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

For a detached packet, run from its output tree with `ROOT` set to the
absolute reference root. Otherwise the default is the script's `parents[3]`.
Adding `--write` regenerates only [records.json](records.json) and
[placed.bin](placed.bin) beside the script after the comparisons pass.
The default checks both files and the five manifest entries. See [offline.log](offline.log).

* [Unit sweep](../RE-001-node115-unit-sweep/README.md) records 42 and 43,
  `bodies.bin` offsets 46100 and 46502, come from the six-unit
  [UserUsd and UserNonce derives](../RE-004-i3908-p02g-order-core-pretty/harness/l/src/body.rs).
* [Pretty row](../RE-001-i3929-pretty-un-row/README.md) record 0,
  `bodies.bin` offset 0, comes from [write_row](../RE-001-i3929-pretty-un-row/probe.rs)
  with the borrowed Vec address and decimal profiles and inline threshold 250.

These are archived Rust 1.95.0 ThinLTO sections. No new build was performed.
The verifier pins each unplaced SHA-256, checks the actual FDE start and range
against the complete section, and decodes its zero operands. It hashes the
ELF for authentication. During prediction a guarded ELF stream rejects
any read overlapping even one byte of any test range.
It constructs all candidates before opening the test windows, registry,
original records or prior placements. Only the original compiler sections
supply code. No masks, padding, trimming or prior placed binary input.

## How to reproduce a field

In each record, offsets are decimal byte offsets from the indicated VA.
`via` lists peer FDE starts plus **operand** offsets. Decode each peer
instruction from its FDE start and add the signed displacement to its end.
All 112 references are checked. Witnesses for a field must agree. Encode that destination minus
`(writer VA + offset + 4)` as signed little-endian i32. Kinds 2, 4 and 9
are PC32, PLT32 and GOTPCREL with addend −4. For kind 9 the destination is
the slot. `original` and `assigned` are bytes in file order. The verifier
checks the compiler relocation list, each decoded destination, both raw
comparisons and the complete concatenation in table order. The original
168 unequal byte offsets are retained. No bytes differ after placement.

* **Key copies.** The adjacent MessagePack writers have arity two, the
  same ordered keys, address at +8 and qword at +0. The next aligned
  functions `0x5afce10` and `0x5afd850` give `user,usd` at
  `0x459fa4,0x93eafc` and `u,n` at `0x93e6fd,0x93eaff`.
  The immediately preceding `0x44d4580` gives `0x7d1144,0x7d0933`.
  Equal strings in a different pool are distinguishable.
* **402-byte writers.** The `destination,usd` writer `0x5afebd0` supplies the
  common address, formatting, reserve and panic roles. Its `usd` entry
  at +228 calls `0x507d670`. The spelled-out `nonce` in `0x5b04fe0`
  instead calls `0x506b0f0` at +282. Both pass through the same key helper
  and load a qword from the supplied value pointer.
* **770-byte writer.** The bracketing address/USD writers `0x44d3d10` and
  `0x44d5f70` agree on the shared roles, including both overflow locations
  `0x648cff8` and `0x648cfe0`. The inline `nonce` paths in `0x44cd620`
  and `0x44ce360` pass a qword in RSI to `0x43cdf40`, which compares with
  10000 and references the digit pairs 00 through 99.

All 184 field-byte flips fail full equality. The nine `wrong_choices`
triples give offset, alternative destination and resulting differing offsets.
They include crossed entry calls, alternate literal copies, the `nonce`
path at `0x44ef480` with a serializer in RSI, and the decimal and overflow
operands of `0x3c39420`. Both alternate overflow records even have the
same file, line and column as the selected records.

## R1 and limits

Under [R1](../RE-001-node115-ownership-rules/rules.md) the full outer field
set decides. Each writer supplies both keys and values, including 20 address
bytes with 42 bytes of scratch. In `0x36784f0` the ten-byte name
`UserAndUsd` accompanies the two relocated strings at `0x648c390`.
The Q branch of `0x5364df0` calls `0x5afcc70`. In `0x1f541b0` two
length errors cite `struct UserAndNonce with 2 elements`, both missing
and duplicate field paths select one-byte `u` or `n`, and the visitor
slot leads to `0x292ce10` naming the same struct. The earlier
[withdrawal paths](../RE-001-i3917-bridge-row-placement/paths.log) separately
support both u/n writers.

The [type rulings](../RE-001-node115-ownership-rules/types.tsv) bound
all three to **probable bridge**. UserAndNonce rests on T3 holders.
UserAndUsd rests on T4 review because generic holders leave T3 silent.
This supports the published USD answer and the two tentative nonce rows.
Unique nominal types, exhaustive holders and independent whole-link layout
remain open. Peer VAs are measurements of this one ELF. No gate or ownership
change is requested. A next check is whether a reconstructed link can choose
these duplicate literal and panic locations without peer addresses.
