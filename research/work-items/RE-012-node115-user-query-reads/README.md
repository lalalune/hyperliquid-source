# RE-012 #3921: Eight profiled read closures of info queries, seven of them by user

- Component: info-api; dependencies: none. Issues: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7fc0ea872e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 8 complete functions of the node (15,173 bytes, 13,638 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2a37dc0` | 1,663 | main | `profiled read closure: delegations of a user` |
| `0x2a3b6a0` | 2,162 | main | `profiled read closure: votes of a user` |
| `0x2a42a60` | 1,634 | main | `profiled read closure: exchangeStatus` |
| `0x2a49ce0` | 2,175 | main | `profiled read closure: userVaultEquities of a user` |
| `0x2a4e390` | 1,675 | main | `profiled read closure: approvedBuilders of a user` |
| `0x2a4f580` | 1,739 | main | `profiled read closure: extraAgents of a user` |
| `0x2a53be0` | 1,835 | main | `profiled read closure: userStarState of a user` |
| `0x2a55b20` | 2,290 | main | `profiled read closure: leadingVaults of a user` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Each function is the closure that `ProfiledRwLock::compute_read` runs inside its outer lock scope, for one query of the info server. RDI is the
reply. Seven of them take RSI = the closure environment {&lock +0, &call site +8, 20-byte user +0x10}; 0x2a42a60 captures nothing, so lock and call site
arrive in RSI and RDX.

Observed in the node code

| Function | Reader | Arguments of the reader | Reply |
|---|---|---|---|
| 0x2a37dc0 | 0x2b7c2b0 (delegations) | chain, copy of the user | vector of plain 40-byte rows |
| 0x2a3b6a0 | 0x235ed60 | iterator over the ring-or-tree map at chain+0x1a28 (ring rows of 0xa0 bytes), copy of the user | vector of plain 0x30-byte rows |
| 0x2a42a60 | 0x2b7c760 (exchangeStatus) | chain | 0x20 bytes: optional vector of strings, one word |
| 0x2a49ce0 | 0x2350ba0 | iterator over the map at chain+0x1588 (ring rows of 0xd0 bytes), copy of the user, chain | vector of plain 40-byte rows |
| 0x2a4e390 | 0x2ef4050 (approved builders), through the GOT | chain+0x1348, copy of the user | vector of plain 20-byte rows |
| 0x2a4f580 | 0x2b7c650 (extraAgents) | chain, copy of the user | vector of 0x40-byte rows with a string at +0x10 |
| 0x2a53be0 | 0x2eed750 (star rows) | the 0x510-byte rows of the vector at chain+0x1330, copy of the user | ring-or-tree map, 0x20 bytes |
| 0x2a55b20 | 0x23703e0 | iterator over the map at chain+0x1588, copy of the user | vector of 0x30-byte rows with a string at +0 |

- The chain is the box at lock+0xb00. The user is copied once at the entry and once more before each of the two reader calls (with and without tracking).
- The map iterator is built inline: a negated tag at +0 with overflow means the tree (+8 root, +0x10 height, +0x18 length), otherwise the ring (capacity +0,
  buffer +8, head +0x10, length +0x18) becomes two row ranges.
- The lock part is the one described in RE-012-node115-dex-named-reads: call site copy, enabling byte lock+0xb20, timed acquisition of the raw lock at +0x6a8,
  tracking at +0x28 with the writer stamp at +0x118 and the origin at +0x120, overlap taken under the guard, release, hold time, sampling with 50
  (0x1562120), recording (0x4771f70) after the release, and the lazy report 0x64f01c0 above 3.0 seconds of wait plus hold.
- Replies with owned parts have three cleanup functions: for the timed measurement, for the reply, and for the reply with its overlap.

What the source shape had to say for equal bytes (new against RE-012-node115-dex-named-reads)

- The helper that measures and reports is only a candidate for inlining (`#[inline]`), not `#[inline(always)]`. It is then simplified before it is inlined, and
  the closure argument keeps its own stack slot with lifetime marks. With `#[inline(always)]` the compiler merges that slot with a later copy, loses the marks,
  and the two halves of the call site copy come out in the other order.
- The reader closure is the second argument and the copy of the call site the last one; the slot of that copy is declared before both.
- The user is passed as `&user` out of a `move` closure, which gives the copy before each reader call.
- The map iterator is an enum of the two row iterators inside one more wrapper; without the wrapper the choice of the tree root is compiled differently.

Inferred: all names. The query names follow the request table of RE-001-i11361-w20-info-request-evidence. Key and value types only fix sizes and ownership; the
reader bodies are placeholders. Compared with `src/net-utils/src/rw_lock.rs`: `compute_read` has neither the wait and hold measurement nor the report above three
seconds, which all eight functions contain.

Build devices: `#[inline(never)]` on the outer scope and on the reader stubs; a second crate `sampler` for everything reached outside the reading crate (sampler,
recorder, mode, writer stamp accessor, builders reader, map type); the lazy report value in another module, so that it is a named symbol; stand-in types.
The eight bodies are equal at 2, 4, 8, 12 and 16 codegen units and differ at one unit.

Open: the readers 0x235ed60, 0x2350ba0 and 0x23703e0, and the closures of the same family whose replies are small values.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 32 referenced symbols: 18 equal body; 10 different body; 3 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `user_query_reads::model::vault_rows::<sampler::Rows<sampler::Either<core::iter::adapters::` | `0x23703e0` | nothing | different body: 156 bytes built, 1168 in the node |
| `user_query_reads::model::equity_rows::<sampler::Rows<sampler::Either<core::iter::adapters:` | `0x2350ba0` | nothing | different body: 165 bytes built, 836 in the node |
| `user_query_reads::model::vote_rows::<sampler::Rows<sampler::Either<core::iter::adapters::m` | `0x235ed60` | nothing | different body: 156 bytes built, 1049 in the node |
| `user_query_reads::model::delegations` | `0x2b7c2b0` | delegations native token guard, user ring and tree lookup, validator iterator se (RE-012-info-delegations-reader-115) | different body: 122 bytes built, 507 in the node |
| `user_query_reads::model::agents` | `0x2b7c650` | extraAgents response vector reader (RE-001-node115-i3929-pair-a) | different body: 122 bytes built, 262 in the node |
| `user_query_reads::model::status` | `0x2b7c760` | exchangeStatus strict post-only time comparison, optional diagnostic and millise (RE-012-info-exchange-status-115) | different body: 125 bytes built, 710 in the node |
| `user_query_reads::model::star_rows` | `0x2eed750` | foundation L1Map FromIterator, star-state rows (RE-001-node115-residual-star-collect) | different body: 127 bytes built, 310 in the node |
| `sampler::sample_one_in` | `0x1562120` | Random one-in-N sampler (RE-012-node115-timed-attempt-placement) | different body: 20 bytes built, 469 in the node |
| `sampler::record` | `0x4771f70` | net_utils/src/rw_lock.rs blocked-writer delay recorder (RE-002-node115-hashbrown-rwlock-entry-link) | different body: 22 bytes built, 633 in the node |
| `sampler::builders` | `0x2ef4050` | Read approved builders by owner (RE-012-info-builder-keys-115) | different body: 122 bytes built, 310 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-user-query-reads/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-user-query-reads/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
