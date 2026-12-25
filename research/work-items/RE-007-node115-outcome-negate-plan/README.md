# RE-007 #3912 · The plan that negates an outcome, 0x3c01a40

Component `risk` (owner is a lead, see below), called by `action-wire`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses, ends exclusive. The node is
read as data and never run; nothing that is built is run.

**Result.** The complete function 0x3c01a40..0x3c02183 (1,859 bytes) comes out of plain rustc 1.95.0: 1,743 of 1,743 bytes outside its
29 relocation fields are equal, 1,752 bytes are equal with the fields still empty. FDE range, call frame program, CIE, personality and
exception table are equal. The `DW_CFA_nop` padding behind the frame program is 6 bytes in the object and 2 in the node: rustc's
object rounds the record to 8 bytes, the linked file to 4. The function had no registered window before.

## What the function does

Observed in the bytes; the names are descriptive, and the reading agrees with
[RE-010-node115-user-outcome](../RE-010-node115-user-outcome/README.md), which read the same function from its callers.

1. Look up the question at registry offset +0xd8 (code 8 when it is missing).
2. Code 5 when the outcome is the question's fallback, code 4 when it is not among the question's outcomes (the fallback, then the
   ordered set of the named ones).
3. Look up the outcome at registry offset +0x90 (code 8); its second token is at +0x38 of the row.
4. Parse the amount text with the decimals at +0x10 of the spot state (code 1; the parser's own error is dropped).
5. Read the user's balance of that token: the user map is at +0x370 of the spot state, a missing user reads a lazily made empty
   account. Free balance is total minus hold; a negative one is reported as an overflow event at `l1/src/qtys/impl_wei.rs:6:1` and
   counts as 0. Code 3 when it is less than the amount.
6. One leg (outcome, first token) for every other outcome of the question.

## Build

[build.sh](build.sh) builds [harness](harness) once: 16 codegen units, ThinLTO, `opt-level=3`, overflow checks, unmodified vendored
indexmap 2.10.0, hashbrown 0.15.4 and tikv-jemallocator 0.6.0. `-Clinker=true` skips the link; the compared objects are complete before
it. No other LLVM tool runs and no code generation flag is used. indexmap's source path is remapped to the path in the node's strings.

What decided the shape, from single scratch builds that are not kept:

- `Question::outcomes` has no `#[inline]`, and the registry's methods stand in the module of the spot state, next to a private `static`
  for the empty account. With the `static` in another codegen unit it is reached through the GOT (the node uses a direct operand).
- `question` and `outcome` take the id **by value**. With a reference the id keeps its stack slot for the whole function, and the frame
  has another layout.
- The user (20 bytes) is passed by value.

Build devices, not claims about the node's source: `negate_filtered` and `users.rs` are other users of the helpers, so that
lookups stay separate functions; `free_of` is `#[inline(always)]`; `negate` is `#[inline(never)]`.

## Check

[compare.py](compare.py) takes the symbol and its relocations from the object ([body.bin](body.bin), unplaced;
[records.json](records.json)). The destinations of the 29 fields are **read from the node** (owner's decision of 2026-12-17).
[placed.bin](placed.bin) is `body.bin` with `S + A - P` in the fields, so equality in those 116 bytes only shows that each destination
is used consistently. The audit is:

- every field is the operand of one decoded instruction; each symbol has one address, and no two symbols share one, with one exception:
  the hash functions of the two maps with `u64` keys. This build gives both the same code, and the node calls 0x47172c0 for both;
- data is compared by content: the 88-byte lazy value (two fields point at its state, +0x50), the vtable of its initializer, and the
  file, line and column of the Locations (`impl_wei.rs` 6:1, `once.rs` 219:20, indexmap `map.rs` 762:26);
- `_rjem_sdallocx`, `_Unwind_Resume` and the slots are tied through the dynamic relocations of the node;
- `--registry` shows a registered window or an import at all 20 destinations.

Called functions, against the bodies that this build gives. No credit is taken for them here:

| Equal outside fields, unwind equal | Not equal in this build |
| --- | --- |
| 0x3ed2b10, 0x3ed2280, 0x4716cc0, 0x45584b0, 0x43bbbf0, 0x5c87d50, 0x1680cbf | 0x47172c0 (355 bytes for 371), 0x37c4aa0 (439 for 471), 0x3d08df0 (1,035 for 842, stand-in error type), 0x3c4a730 and 0x4524e40 (stand-ins) |

The controls change every byte outside the fields, drop every relocation, move every destination, and change data, pointers, imports,
sizes and the frame program: 1,822 changed inputs, all refused.

```sh
P=research/work-items/RE-007-node115-outcome-negate-plan
bash $P/build.sh work/neg-a && bash $P/build.sh work/neg-b
python3 -B $P/compare.py --objects work/neg-a/objects work/neg-b/objects --registry
python3 -B $P/compare.py --check
python3 -B -m unittest tests.test_risk_outcome_negate_plan_115
```

[offline.log](offline.log) is the output for two clean builds on macOS arm64 for `x86_64-unknown-linux-gnu`. No Linux build was made.

## Limits and open points

- **Owner.** `risk` rests on the place of the function in a run of `l1::spot_clearinghouse` functions
  ([RE-001-node115-open-lead-rulings](../RE-001-node115-open-lead-rulings/README.md), basis `order-bracket`). That is a lead, not a
  proof: the function passes no type name, and its own Location is in `l1/src/qtys/impl_wei.rs`, which travels with the macro. Other
  lists call it undecided. Its callers 0x283b5b0, 0x567c830 and 0x567d220 are `action-wire`.
- **The Location `l1/src/qtys/impl_wei.rs:6:1` is open.** The harness has a file with this path and a macro call on this line because the
  node's Location says so. It is a probe, not recovered source.
- The two function pointers in the initializer's vtable and the one in the lazy value are read from the node; that the functions behind
  them do the same is not shown here.
- Row, state and error types reproduce sizes and offsets only. Any types with the same layout would give this body.
- The sibling 0x3c01190 (merge of a question, 2,210 bytes) is not matched.
