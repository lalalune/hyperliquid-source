# Registration of a spot pair (0x55c4cc0, 0x55c5530)

- Component: assets; dependencies: none. Issues: #3908, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `0524b2bba1`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (4,296 bytes, 4,060 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x55c4cc0` | 2,148 | main-u16 | `Spot pair registration, state with the record kind at +0xb9a: admission or deployer check, pair and book, cost, event` |
| `0x55c5530` | 2,148 | main-u16 | `Spot pair registration, state with the record kind at +0x170a: admission or deployer check, pair and book, cost, event` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

Registration of a spot pair by a deploy action, for the two state layouts of the node (0x55c4cc0: record kind at +0xb9a, books at +0x3ad8; 0x55c5530: +0x170a and +0x4648). In order:

1. The base token (first of the two token numbers) is looked up in the token table (rows of 0x158 bytes; length at +0xb8 of the state). If it already has a pair (its pair list at row +0x50 is not empty), the admission 0x55ba3c0 is asked for a cost, with the open auction (tag at +0x3a80 / +0x45f0, 2 = none). Otherwise the deployer of the token (tag at row +0x142, 20 bytes behind it) must be the user; for an active validator (0x36c8430) or the zero address it must be absent. Else error 0xef.
2. The pair is registered (0x3c484f0) with the time of the block. The price gets as many decimals as the wei decimals of the quote token (row +0x49) less the size decimals of the base token (row +0x48), checked for underflow (panic location spot_meta.rs:1055:9).
3. The decimal price becomes integer units (0x421e9d0, rounding mode 1). On an error or zero units the pair is taken out of both tables again and the error is 0x152.
4. The book of the pair is made (0x591e620).
5. With an admission: the transaction hash is built (0x421dc00, zero without a context), the cost is held (0x3bf4b00; error 0x18f when the balance is too small), the price paid is written into the auction unless the admission was reserved, the balance is changed (0x3bfa910), the cost is added to the fees of the token (0x4dc0cd0, 0x4da6840; an overflow is reported and saturates), and an event with the token name and the amount in units of the token is recorded (0x3fbb2a0 / 0x51fb310).

**Observed**: offsets, sizes, constants, error tags, order of the steps, call targets. **Inferred**: all names, among them "admission", "reserved" and "auction", and the meaning of the event; only the event variant that is built here has fields, the others are stand-ins of the right size.

**What the code showed**: the last step is a function of its own that takes the `Option` of the admission; the user, the time and the token pair are passed by value; the price check takes the whole `Result` (its slot lives while the error 0x152 is built); the sum of the fees is `*fee = *fee + cost`, not `+=`.

**Build devices**: size tests in small helpers that vanish once the types are known (macro `fat`) keep rustc's MIR inliner away from them; one direct caller per function, so that the function stays private; `#[inline(never)]` on the callees, whose bodies are stand-ins that may unwind. The library crate has 16 codegen units; 4 gave the same bytes, 1 and 2 did not in the search harness.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 24 referenced symbols: 16 different body; 5 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `l1::qtys::overflow_event` | `0x4524e40` | foundation overflow_event::overflow_event (RE-001-node115-overflow-event-identit (RE-001-node115-overflow-event-identity) | different body: 61 bytes built, 369 in the node |
| `l1::qtys::Px::to_units` | `0x421e9d0` | decimal to integer units with three rounding modes (RE-010-i3914-l1-shared-relocations-wave1) | different body: 72 bytes built, 740 in the node |
| `l1::state::Validators::is_active` | `0x36c8430` | staking is_active_validator complete function (RE-008-i3928-staking-bound-relocations-115) | different body: 71 bytes built, 838 in the node |
| `l1::state::event_hash` | `0x421dc00` | L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack  (RE-010-i3914-l1-shared-relocations-wave3) | different body: 75 bytes built, 1393 in the node |
| `l1::state::token_name` | `0x421b2e0` | bound to symbol /^_ZN2l15state10token_name17h[0-9a-f]{16}E(\.llvm\.\d+)?$/ (RE-004-node115-spot-deploy-genesis) | different body: 147 bytes built, 331 in the node |
| `l1::state::Fees::entry` | `0x4dc0cd0` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 109 bytes built, 995 in the node |
| `l1::state::Sink::send` | `0x3fbb2a0` | Action dispatch record vote event (log copy) at (RE-010-i3924-action-dispatch-relocations-wave2) | different body: 253 bytes built, 384 in the node |
| `l1::state::Sink::send` | `0x51fb310` | log a ledger event with a user list, when the event log is open (RE-004-i3908-p02b-event-writers) | different body: 253 bytes built, 394 in the node |
| `l1::state::Entry::or_default` | `0x4da6840` | foundation _ZN17foundation_l1_map18Entry$LT$K$C$V$GT$10or_default17h0d1f1420ff9a (RE-001-node115-l1map-dispatch-references) | different body: 66 bytes built, 206 in the node |
| `l1::state::admit` | `0x55ba3c0` | SpotDeploy optional admission and limit (RE-010-node115-deploy-admission) | different body: 130 bytes built, 652 in the node |
| `l1::state::admit` | `0x55ba3c0` | SpotDeploy optional admission and limit (RE-010-node115-deploy-admission) | different body: 130 bytes built, 652 in the node |
| `l1::state::Ledger::hold` | `0x3bf4b00` | SpotClearinghouse hold reservation (raise hold_wei while hold+wei fits total_wei (RE-007-i3916-risk-relocations-wave2) | different body: 81 bytes built, 293 in the node |
| `l1::state::Ledger::apply` | `0x3bfa910` | spot balance apply-delta: IndexMap<Address, Balances>::entry(user).or_default(), (RE-004-node115-spot-balance-apply-delta) | different body: 74 bytes built, 761 in the node |
| `l1::state::add_book` | `0x591e620` | nothing | different body: 61 bytes built, 621 in the node |
| `l1::spot_meta::SpotMeta::register` | `0x3c484f0` | Spot registration, first pair and duplicate checks (RE-004-first-spot-115) | different body: 77 bytes built, 778 in the node |
| `core::ptr::drop_in_place<l1::err::L1Error>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 892 bytes built, 842 in the node |

Panic locations in first-party files: the node names `l1/src/qtys/mod.rs:835:1`, `l1/src/spot_meta.rs:1055:9`, `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:125:37`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-pair-registration/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-pair-registration/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
