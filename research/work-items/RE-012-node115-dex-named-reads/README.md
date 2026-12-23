# RE-012 #3921: Seven profiled read closures of info queries that carry a name

- Component: info-api; dependencies: none. Issues: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `022a7991d8`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (16,360 bytes, 14,984 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2a44610` | 2,340 | main | `profiled read closure: perpDexLimits by DEX name` |
| `0x2a46df0` | 2,321 | main | `profiled read closure: clearinghouseState by DEX name and user` |
| `0x2a48550` | 2,340 | main | `profiled read closure: perpAnnotation by asset name` |
| `0x2a4ac50` | 2,356 | main | `profiled read closure: openOrders by DEX name and user` |
| `0x2a4b590` | 2,356 | main | `profiled read closure: subAccounts by DEX name and user` |
| `0x2a51d10` | 2,307 | main | `profiled read closure: marginTable by DEX name and table id` |
| `0x2a54310` | 2,340 | main | `profiled read closure: meta by DEX name` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Each function is the closure that `ProfiledRwLock::compute_read` runs inside its outer lock scope, for one query of the info server. RDI is
the reply, RSI the closure environment {query by value, &lock, &call site}.

Observed in the node code

| Function | Query bytes | Lock, site at | Reply bytes | Reader | Cleanup: measurement, reply, reply with overlap |
|---|---|---|---|---|---|
| 0x2a44610 | 0x18 (string) | +0x18, +0x20 | 0x70 | 0x297b8c0 (perpDexLimits) | 0x29ea8e0, 0x29e4f80, 0x29e76f0 |
| 0x2a48550 | 0x18 (string) | +0x18, +0x20 | 0x70 | 0x297bfa0 (perpAnnotation) | 0x29ea660, 0x29e4e60, 0x29e74a0 |
| 0x2a54310 | 0x18 (string) | +0x18, +0x20 | 0x70 | 0x297b760 (meta) | 0x29e9c60, 0x29e1890, 0x29e6680 |
| 0x2a4b590 | 0x30 (string, 20-byte user) | +0x30, +0x38 | 0x70 | 0x297acc0 (subAccounts) | 0x29eb6c0, 0x29e5fb0, 0x29e91e0 |
| 0x2a4ac50 | 0x30 | +0x30, +0x38 | 0x70 | 0x297ae90 (openOrders) | 0x29ea400, 0x29e3600, 0x29e71c0 |
| 0x2a46df0 | 0x30 | +0x30, +0x38 | 0x80 | 0x297bb50 (clearinghouseState) | 0x29ea370, 0x29e3570, 0x29e7130 |
| 0x2a51d10 | 0x20 (string, u32) | +0x20, +0x28 | 0x80 | 0x297c430 (marginTable) | 0x29e5e80 for all |

- Sequence: copy the 24-byte call site; read the enabling byte lock+0xb20; time the acquisition of the raw lock at +0x6a8 (slow path
  0x5bb1a60); with tracking (+0x28, absent when the nanoseconds at +0x128 are 1,000,000,000) take the entry time against the origin at
  +0x120; call the reader with the query by value and the boxed chain at +0xb00; with tracking load the writer stamp at +0x118 and compute
  the overlap; release the guard; take the hold time; if the enabling byte and lock+0x6a0 are set call 0x1562120 with 50 and ignore its
  result; record an overlap through 0x4771f70(tracking, site, seconds); if wait plus hold exceeds 3.0 seconds and the mode byte at 0x64f06c0
  asks for it, force the lazy value at 0x64f01c0.
- A non-finite wait or hold counts as 0.0. The overlap is taken while the guard is held and recorded after its release.
- The query is dropped by the reader. On unwinding before that call the closure releases the guard first and the name after it.
- Three separate cleanup functions per reply type show three layers: the timed measurement, the pair of reply and overlap, and the reply.

What the source shape had to say for equal bytes

- The measurement takes the acquisition as a closure of its own, declared before the reader. Otherwise the two releases of the name on the
  unwind paths are not merged (22 bytes more).
- The tracking field reaches the helper as an argument, so its address is formed before the measurement.
- The stack slot of the site copy is live before the reader closure is stored, and the copy follows it. This decides which half of the
  24 bytes is copied first.
- wait, held and value are fields of a struct. In a tuple the value keeps its place behind both times; in the struct a 16-byte aligned reply comes first.

Inferred: all names. The query names follow the readers, which other packets identify; `L1Map`, `Annotation`, `Meta`, `MarginTable` and the row types
fix only size, alignment, release order and niches, read from the cleanup functions. The reader bodies are placeholders.

Compared with `src/net-utils/src/rw_lock.rs`: `compute_read` agrees on taking the overlap under the guard, releasing, sampling and then
recording. It has neither the wait and hold measurement nor the check for more than three seconds, which all seven functions contain.

Build devices: `#[inline(never)]` on the outer scope and on the reader stubs; a second crate `sampler` for everything outside the reading crate (sampler, recorder,
mode, writer stamp accessor, error cleanup); the lazy report value in another module, so that it is a named symbol; `hold`, a second owner of
`Option<Annotation>` and `Meta` in the module of the closures, because in the node 0x2a40320 and 0x29ee570 also call their cleanups 0x29f4cd0 and 0x29ef6b0;
stand-in types. The seven bodies are equal at 2, 4, 8, 12 and 16 codegen units; at one unit the closures with a plain string query differ.

Open: the readers themselves and the callers of the scope.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 39 referenced symbols: 25 different body; 6 equal body; 3 same length; 3 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<core::result::Result<core::result::Result<dex_named_reads::mode` | `0x29e5e80` | core (rustc 1.95.0) core::ptr::drop_in_place<core::Result<core::Result<(alloc::v (RE-002-node115-rust-core-p04-drops) | different body: 89 bytes built, 88 in the node |
| `core::ptr::drop_in_place::<core::result::Result<core::option::Option<dex_named_reads::mode` | `0x29e4f80` | drop_in_place::<Result<Option<L1Map<String, u64>>, Info error>> (perpDexLimits r (RE-012-i3921-perp-dex-limits-result-drop) | same length, 154 fixed bytes differ |
| `core::ptr::drop_in_place::<core::result::Result<core::option::Option<alloc::vec::Vec<dex_n` | `0x29e5fb0` | subAccounts result cleanup (RE-012-info-result-unwind-115) | different body: 154 bytes built, 116 in the node |
| `core::ptr::drop_in_place::<core::result::Result<core::option::Option<dex_named_reads::mode` | `0x29e4e60` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 22 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<core::result::Result<alloc::vec::Vec<dex_named_reads::model::Op` | `0x29e3600` | openOrders result cleanup (RE-012-info-result-unwind-115) | different body: 139 bytes built, 138 in the node |
| `core::ptr::drop_in_place::<core::result::Result<dex_named_reads::model::ClearinghouseState` | `0x29e3570` | clearinghouseState result cleanup (RE-012-info-result-unwind-115) | different body: 160 bytes built, 144 in the node |
| `core::ptr::drop_in_place::<core::result::Result<dex_named_reads::model::Meta, sampler::Act` | `0x29e1890` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 22 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<dex_named_reads::lock::Timed<(core::result::Result<core::option` | `0x29ea8e0` | exact copy of node115-info-api-i3921-perp-dex-limits-result-drop-29e4f80; every  (RE-001-node115-exact-copy-registration) | same length, 154 fixed bytes differ |
| `core::ptr::drop_in_place::<dex_named_reads::lock::Timed<(core::result::Result<core::option` | `0x29eb6c0` | core (rustc 1.95.0) drop glue for Result<Option<Vec of 0x158-byte items>, E> wit (RE-002-node115-rust-core-drop-glue) | different body: 154 bytes built, 116 in the node |
| `core::ptr::drop_in_place::<dex_named_reads::lock::Timed<(core::result::Result<core::option` | `0x29ea660` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 22 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<dex_named_reads::lock::Timed<(core::result::Result<alloc::vec::` | `0x29ea400` | exact copy of node115-info-result-unwind-29e3600; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 139 bytes built, 138 in the node |
| `core::ptr::drop_in_place::<dex_named_reads::lock::Timed<(core::result::Result<dex_named_re` | `0x29ea370` | exact copy of node115-info-result-unwind-29e3570; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 160 bytes built, 144 in the node |
| `core::ptr::drop_in_place::<dex_named_reads::lock::Timed<(core::result::Result<dex_named_re` | `0x29e9c60` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 22 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<(core::result::Result<core::option::Option<dex_named_reads::mod` | `0x29e76f0` | exact copy of node115-info-api-i3921-perp-dex-limits-result-drop-29e4f80; every  (RE-001-node115-exact-copy-registration) | same length, 154 fixed bytes differ |
| `core::ptr::drop_in_place::<(core::result::Result<core::option::Option<alloc::vec::Vec<dex_` | `0x29e91e0` | core (rustc 1.95.0) drop glue for Result<Option<Vec of 0x158-byte items>, E> wit (RE-002-node115-rust-core-drop-glue) | different body: 154 bytes built, 116 in the node |
| `core::ptr::drop_in_place::<(core::result::Result<core::option::Option<dex_named_reads::mod` | `0x29e74a0` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 22 bytes built, 20 in the node |
| `core::ptr::drop_in_place::<(core::result::Result<alloc::vec::Vec<dex_named_reads::model::O` | `0x29e71c0` | exact copy of node115-info-result-unwind-29e3600; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 139 bytes built, 138 in the node |
| `core::ptr::drop_in_place::<(core::result::Result<dex_named_reads::model::ClearinghouseStat` | `0x29e7130` | exact copy of node115-info-result-unwind-29e3570; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 160 bytes built, 144 in the node |
| `core::ptr::drop_in_place::<(core::result::Result<dex_named_reads::model::Meta, sampler::Ac` | `0x29e6680` | same compiled body as node115-fp-exchange-bb-drop-t2-22ff180, but 2 of 2 callee/ (RE-001-node115-exact-copy-registration) | different body: 22 bytes built, 20 in the node |
| `dex_named_reads::model::annotation` | `0x297bfa0` | nothing | different body: 214 bytes built, 1160 in the node |
| `dex_named_reads::model::dex_limits` | `0x297b8c0` | nothing | different body: 214 bytes built, 653 in the node |
| `dex_named_reads::model::open_orders` | `0x297ae90` | openOrders name validation, full row query, compact result and unwind (RE-012-info-open-query-115) | different body: 223 bytes built, 365 in the node |
| `dex_named_reads::model::margin_table` | `0x297c430` | margin-table query: DEX lookup, check_table_id (id < 50 or custom-table hit), re (RE-012-i3921-margin-table-query-297c430) | different body: 244 bytes built, 556 in the node |
| `dex_named_reads::model::sub_accounts` | `0x297acc0` | UNMATCHED unmatched same-extent candidate: subAccounts reader (name check, DEX l (RE-012-i3921-user-rows-query-297acc0) | different body: 223 bytes built, 455 in the node |
| `dex_named_reads::model::clearinghouse_state` | `0x297bb50` | clearinghouseState reader by DEX name: 100-byte name guard, DEX lookup, reply bu (RE-012-i3921-clearinghouse-state-by-dex) | different body: 222 bytes built, 351 in the node |
| `dex_named_reads::model::meta` | `0x297b760` | Meta request by DEX name (RE-012-info-meta-by-name-115) | different body: 214 bytes built, 341 in the node |
| `sampler::sample_one_in` | `0x1562120` | Random one-in-N sampler (RE-012-node115-timed-attempt-placement) | different body: 20 bytes built, 469 in the node |
| `sampler::record` | `0x4771f70` | net_utils/src/rw_lock.rs blocked-writer delay recorder (RE-002-node115-hashbrown-rwlock-entry-link) | different body: 22 bytes built, 633 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-dex-named-reads/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-dex-named-reads/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
