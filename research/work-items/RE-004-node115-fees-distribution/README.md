# RE-004 #3913: Distribution of a collected fee (0x3c1ae50)

- Component: fees; dependencies: none. Issues: #3913.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `21649b8fe5`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,320 bytes, 1,162 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c1ae50` | 1,320 | main | `Distribution of a collected fee into the credits of users` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`0x3c1ae50` (1,320 bytes) books one collected fee into the credit ledger of the fee tracker. Its callers are 0x3c10000 and 0x44896f0. Three earlier packets describe the
behavior and stopped at unequal rebuilds (RE-004-fees-indexed-distribution, RE-004-node115-fee-distribution-identity, RE-004-fees-indexed-distribution-wei-probe); the
row they registered as unmatched is replaced by this equal one.

Observed in the node code

- Arguments: RDI = fee tracker, RSI = address, RDX = token, RCX = fee. The fee has an optional primary part (tag at +0, amount +8, address +0x10), an optional list of shares
  (vector at +0x28 whose capacity is the niche, total +0x40, address of the remainder +0x48) and three amounts: gross +0x60, rebate +0x68, protocol +0x70.
- The credits of (address, token) are created if needed: hash 0x4717440, probe 0x3ee6280, `or_default` 0x4717c50 on the map at +0xb0, then the token map at +0xa0 of the row
  (0x3cd7aa0, 0x3f14bc0). Word +0x28 grows by the protocol amount.
- With a primary part: word +0x20 grows by gross - rebate - protocol, word +0x18 by the primary amount, and word +8 of the recipient's credits by the same amount. The row of the
  recipient is created through 0x4718060, a second copy of the creation code that also gets the address of the recipient in RSI and ignores it.
- With a list and a total other than zero: each 32-byte row holds a share in hundred-thousandths and an address. A share above 1.01 is skipped. The amount is share * total as
  a float, a value that is not finite counts as 0, at most 2^64, then cut to an integer. An amount above what is left is skipped, otherwise 0x3c1a250 credits it.
  What is left at the end goes to the last address, also through 0x3c1a250.
- Sums report a carry through 0x4524e40 with Location l1/src/qtys/mod.rs:835:1 and saturate; differences report with l1/src/qtys/impl_wei.rs:6:1 and give 0.

What the source had to say for equal bytes

- The default row stores its fields in the order address, cached state, map, date, map. With this field order and default layout rules both copies of the creation code
  (0x4717c50 and 0x4718060) are equal too.
- The scaling function sits in the crate of the caller and is too large for inlining before code generation, so its `Option` still exists when LLVM joins the two checks of the
  loop into one block. That gives the second comparison with 1.01. In another crate, or written shorter, one comparison is left.
- Both checks leave the round with `continue`, and the copied address is passed on by value to a small forwarding function. The copy then has no storage markers, the failing
  checks jump straight to the head of the loop, and the loop is not rotated.
- The credit function takes the address by reference: the last call passes the address inside the fee without a copy.
- The parts of the list are bound in the pattern, which computes the address of the last recipient before the loop.

Inferred: all names, and that the unread words exist only as space. The limit is written as a range test; the code shows only "not at most 1.01".

Build devices: a second crate for the overflow report, `remove` as a second user of the user map, `#[inline(never)]` on the three credit functions, and `weight`, a function without
effect that keeps the quantity module a codegen unit of its own. The body is equal at 7, 10, 15 and 16 codegen units.
0x3c1a3f0, already registered elsewhere, is equal in this harness too. 0x3c1a250 is not (435 bytes here, 411 in the node): it is matched in RE-004-node115-indexed-fee-credit.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 5 different body; 3 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<fees_distribution::ledger::Address, fees_distribution::ledger::Us` | `0x4717440` | action-dispatch RandomState / DefaultHasher address hash (RE-002-node115-indexmap-hash-calls-link) | different body: 388 bytes built, 363 in the node |
| `<fees_distribution::ledger::FeeTracker>::credit_split` | `0x3c1a250` | FeeTracker indexed credit secondary (RE-001-i3913-fees-relocations-wave2) | different body: 435 bytes built, 411 in the node |
| `<node115_base::l1_map::Entry<u64, fees_distribution::ledger::Credits>>::or_default` | `0x3f14bc0` | foundation _ZN17foundation_l1_map18Entry$LT$K$C$V$GT$10or_default17h0a257cb6eec7 (RE-001-node115-l1map-dispatch-references) | different body: 442 bytes built, 265 in the node |
| `<node115_base::l1_map::L1Map<u64, fees_distribution::ledger::Credits>>::entry` | `0x3cd7aa0` | foundation L1Map<u64, [u64; 6]>::entry [src/node115-base/src/l1_map.rs verbatim; (RE-008-node115-l1map-entry-layouts) | different body: 979 bytes built, 985 in the node |
| `outside::overflow` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 16 bytes built, 369 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/impl_wei.rs:6:1`, `l1/src/qtys/mod.rs:835:1`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-distribution/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-distribution/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
