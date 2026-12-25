# RE-011 · #11361 / #3922 · Second system row fee projection

Component `evm-rpc`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference `f3a22efe1cad1572e33636ffed702d9aac77f43c` includes
both prior fee packets. No external source or build.

**Keep `effective_gas_price = row.tx.fee_cap()` for built system rows.**
For a successful second item of type 2, 3 or 4, all 16 bytes of its own
`maxFeePerGas` reach the stored price. Both limits survive in separate
slots. Neither the tip nor any price from item one supplies price bytes.
Zero remains present. This supports [system_tx.rs](../../../src/evm-rpc/src/system_tx.rs)
lines 263–272, 541 and 680–686 for these inputs. A manually populated
response can carry a different price. The writer reads the stored value.

## What was open

The [builder packet](../RE-011-i3922-system-tx-builder-115/README.md)
already gives the cap rule, response examples and a base-presence control.
The [constructor](../RE-011-evm-rpc-transaction-16ef450/README.md)
identifies the metadata layout. The [readers](../RE-011-node115-i11361-feecaps-readers/README.md)
connect the two system methods, their vector descriptor and element calls.
The [writer](../RE-011-node115-i11361-feecaps-writer/README.md) identifies
the inner limits, optional outer field and quantity formatting. The
[receipt](../RE-011-i3922-receipt-effective-price/README.md) and
[uncles](../RE-012-node115-i11361-uncles/README.md) packets concern other
fields. Neither establishes this item's fee origins.

The new check follows distinct input byte positions through the second
iteration, including the per-type staging copies, both price words and
the upper zero fill. It tests when the second item is absent. Prior
instruction records used at the joins are pinned and checked directly
against #115. They are listed as RECHECK ranges in [offline.log](offline.log)
instead of being reprinted. All addresses below are linked ELF VAs.
Offsets are hex, intervals half-open, and table displacements signed i32
from the table base.

## Evidence

### Second item and bounds

* The system call at `0x2a0bdc8` reaches `0x232dff0`. At `0x232e075`
  the input data pointer and length come from vector +8 and +10.
  The end is data + (length × 9 << 5). Zero length takes `0x232e09f`
  to `0x232e648`. RBX initially points one 0x120-byte row ahead.
  At `0x232e113..0x232e132` all 16 bytes at RBX−120 must match the
  (5,0) qword pair at `0x4507f0` to stop before copying. No type 5
  transaction is inferred. The saved cursor at stack +0 is restored at
  `0x232e250` or `0x232e278` via table `0x5ea758`.
* Both successful append tails return to `0x232e0f0`. RBX advances
  0x120 and the saved current pointer at +98 plus 0x120 is compared
  with the end at +40. Equality exits at `0x232e10d` before any next
  load. Thus length one and a stop in position two both yield only
  one item after a valid first row.
* The output length and capacity start at zero. Equality at
  `0x232e5ed` reaches `0x232e5f9` through slot `0x64e21e8`.
  At `0x16e0b7d..0x16e0bbc` twice zero selects capacity four, with
  alignment 0x10 and element size 0x230. Successful growth writes
  pointer and capacity. The second append skips growth (1 ≠ 4).
  `0x232e5ff..0x232e61e` copies to data + length × 0x230 and
  increments length. The vector returns at `0x232e666`.
* Using the readers' descriptor handoff, `0x260b181` calls `0x255bc60`.
  Zero skips all elements. On first success at `0x255bc98`, remaining
  bytes become length × 0x230 − 0x230. For length two, `0x255bcc3`
  falls through and `0x255bce0` calls `0x22e0590` with data +230.
  The next subtraction leaves zero and the success back edge exits.

| Field | Input data-relative | Output data-relative | Outer writer object |
|---|---|---|---|
| Second cap | [170,180) | [2d0,2e0) | also supplies price |
| Second tip | [180,190) | [2e0,2f0) | no price bytes |
| Second stored price | same as cap | [240,250) | [1c8,1d8) |
| Price extension | none | none | [1d8,1e8) zero |

### Four fee words through typed assembly

Stack offsets below are local to each function. In the builder the 0x110
bytes from row +10 go via stack +2e0, +5c0 and +4b0 at `0x232e16c`,
`0x232e17f` and `0x232e1aa`. The 0xe0-byte copy at `0x232e1bd`
uses +4a0 as its base and restores the limits to +610 and +620.
`0x232e1f1` through `0x64e22b8` passes +5c0 and return space +190.

In `0x176d6c0`, loads at `0x176d6fe..0x176d713` take cap high/low
from +58/+50 and tip high/low from +68/+60. Table `0x481548` selects
the arms below. Each puts low then high words in memory at +f0/+f8 and
+100/+108. Type 4 saves the low tip at +370 at `0x176da31` and reloads
it at `0x176db49`. Both first-copy alternatives move the fee-bearing
region from +b0 to +1f0. The next copy goes to +390. Types 2 and 4
copy back to +1f0 before writing return +10. Type 3 uses +390 directly.
The table gives call VAs, with the two alternatives in the first column
of calls. Only the numeric fee transfers are interpreted.

| Type | Arm | First copy alternatives | Next and optional copy back | Return copy | Length |
|---|---|---|---|---|---|
| 2 | 176de02 | 176df3b / 176e6f3 | 176dfb4, 176e030 | 176e05c | b0 |
| 3 | 176e0dd | 176e24c / 176e790 | 176e2bb | 176e355 | d0 |
| 4 | 176da19 | 176dc60 / 176e967 | 176dcd9, 176dd55 | 176dd81 | c0 |

The returned word 2/3/4 selects `0x5ea76c` at `0x232e496`. The fees
are at builder +1e0/+1f0. Types 2 and 4 copy +1a0 to +2f0 at
`0x232e50d` and `0x232e4e4`. Type 3 copies 0xd0 bytes from +1a0
to +5c8 at `0x232e57b`, then 0xd8 bytes from +5c0 to +2e8 at
`0x232e59a`. The eight-byte adjustment cancels. All three yield
+330/+340, or +50/+60 relative to the new +2e0 envelope. The internal
tags are respectively 5, 2 and 7.

### Price selection and outer store

At `0x232e456`, zero at +128 is metadata +20 given RDX = stack +108
at `0x232e5db`. Call `0x232e5e3` enters `0x16ef450`. The comparison
against 1 at `0x16ef47f` takes the absent edge to `0x16ef4b3`.
Table `0x47d430` selects `0x16ef4d6` for tags 5 and 7. Tag 2 reaches
`0x16ef4ef` where equality with 2 makes the extra displacement zero.
Each selects +50. Loads at `0x16ef545/549` survive the envelope copy
at `0x16ef58e` to result +50. Stores at `0x16ef5da/5de` write high
to +18 and low to +10 under a present flag at +0.

The adapter reads those two words at `0x22e0686/68f`. The writer's
tag check permits all three. Both high-word paths at `0x22e0701`
keep presence one and clear a further 16 bytes. The low and high
stores at `0x22e07cf/7d7` land at stack +258/+260, followed by the
zero pair at +268 via `0x22e07df/7e4`. Relative to +90 passed at
`0x22e0801` this is the payload after the +1c0 flag. `0x299dffc`
passes the eight-byte `gasPrice` field to `0x2595980`. It advances
by eight and selects `0x29fcd50`. The zero extension restricts the
digit path to `0x29fce60` or `0x29fce90`. The former writes a digit
even for zero. The latter shifts across both words by four bits.
The examples in the log are derived quantities, without runtime fixtures.

## Reproduce

From repository root on Linux x86-64 with Python 3.14.10 and Capstone
5.0.7. Only stdout is produced. The capture used
`python3 -B "$p/verify.py" > "$p/offline.log"`.

```sh
set -euo pipefail
p=research/work-items/RE-011-node115-i11361-system-fee-projection
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
```

The checker uses repository ELF section, symbol and CIE readers. It checks
12 selected actual FDE records, complete linear instruction boundaries
within each, five relocation bindings, and selected directed paths and
operands. No masks. The two prior log digests and inclusive instruction
ranges are in the log. Five list boundaries and six second-row numerical
cases passed, including zero, both sides of 2^64 and 2^128−1. All 22
single-byte mutations of local instruction copies were rejected at their
expected checks. Seven fail by losing byte origins. The rest fail operand
or prior-byte comparisons. Restoring the originals reproduces the result.

## Limits

This is a static inference for well-formed system inputs, successful
calls, valid vector sizes, SysV register preservation, ordinary memcpy
and no unobserved alias writes. PRESERVED records check direct stack
writes and the named registers in selected gaps. Indirect stores, opaque
callees, allocation errors, all-path feasibility and actual archive
admission remain open. No ordinary transaction or receipt price claim.
No captured execution, source change, build, byte comparison, coverage
or gate request. Repository-wide checks belong to the coordinator.
A useful integration check is to compare the source-only second type 3
reply for cap 2^64+7 and tip 2^64+1 against the logged quantities.
