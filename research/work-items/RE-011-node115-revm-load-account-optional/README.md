# revm-context JournalInner::load_account_optional (node 115 0x2971760, 0x5463860)

Two complete .text FDEs of node 115 (SHA-256 a6e2897c...5301) rebuilt from the published revm-context 41.0.0
with rustc 1.95.0. Both are equal to the node outside relocation fields (verify.py, offline.log):

| Node extent | Bytes | Raw-equal | Relocation bytes | Instance |
| --- | --- | --- | --- | --- |
| 0x2971760..0x2971888 | 296 | 260 | 36 | `JournalInner<JournalEntry>::load_account_optional::<&mut up::Db>` with runtime `load_code` and `skip_cold_load` (crate harness/dn) |
| 0x5463860..0x5463973 | 275 | 241 | 36 | the same generic with `load_code = true`, `skip_cold_load = false` propagated as constants (binary crate) |

Component `evm`, dependency `vendored-crates` (published-crate code, not first-party credit).

## Observations (node 115, static disassembly)

- 0x5463860 has two direct callers (0x54659f9, 0x5465a5a); 0x2971760 has three (0x29911a7 inside the
  revm-interpreter load_account at 0x2991160, which passes computed flags, and 0x29a2e70, 0x29a2eda, which pass
  ecx = 1, r8d = 0).
- Both call `load_account_mut_optional` through GOT slot 0x64e6d58 (one shared instance at 0x4323870), the
  database's `code_by_hash` through GOT 0x64e6458 (0x43c8ec0) and `Arc::drop_slow` through GOT 0x64e4fa8 (0x5bde820).
- Both call `OnceLock<Bytecode>::initialize` (from `Bytecode::default_ref`) DIRECTLY, each a different copy:
  0x2971760 calls 0x22f39c5, 0x5463860 calls 0x5b084ff, and `load_account_mut_optional` at 0x4323870 calls a third
  copy at 0x435059c. Each copy has its own cluster of callers (0x29..., 0x54..., 0x43...), i.e. one per crate.

## What the build needs

1. NO -Zshare-generics. `load_account_mut_optional`, `Database::code_by_hash` of up::Db and `Arc::drop_slow` are
   `#[inline(never)]` (or non-generic) and rustc 1.95 shares such instances across crates without share-generics,
   so they are called through the GOT. `OnceLock::initialize` is only `#[cold]`, so every crate makes its own
   copy and calls it directly, as in the node. control_share_generics.py (offline.log) builds the same harness
   with -Zshare-generics=yes for every crate: both bodies then call revm_state's exported initialize through the
   GOT (297 B and 276 B) and neither fits.
2. The upstream crate harness/up instantiates `load_account_mut_optional::<&mut up::Db>` (up::lam), so the
   downstream copies call it instead of inlining it.
3. For 0x2971760: a second downstream crate (harness/dn) whose `load_account_optional` copy has a caller with
   runtime flags (dn::lo3), and whose initialize copy is reached from more than one codegen unit (dn::b::bd,
   `Bytecode::default()`). With all of dn in one codegen unit (rustc merges small units), IPSCCP drops the
   `self` argument of initialize and the body is 289 B; the `bulk*` functions only keep dn's modules large
   enough to stay separate units.
4. cargo +1.95.0 rustc --release --offline --locked --bin re11_host_sstore_115 -- -C save-temps, CARGO_INCREMENTAL=0,
   ThinLTO, opt-level 3, overflow-checks; the post-ThinLTO objects are compared. The harness started as a copy of
   RE-011-i3921-revm-host-sstore-2977910/harness (same package name and features); src/main.rs keeps that
   packet's sstore callers.

## Inferences and unknowns

- Inference: the node crates that hold these copies were built without -Zshare-generics; the `#[inline(never)]`
  sharing rule explains the GOT calls. RE-011-i3921-revm-host-sstore-2977910 reproduces 0x2977910 (same 0x29...
  crate as 0x2971760) WITH -Zshare-generics; its GOT callees (sload_concrete_error, grow_one) are also
  `#[inline(never)]`, so the two packets' flag choices are not yet reconciled. Open question, not checked here.
- Stand-in: up::Db (uninhabited error, out-of-line methods, `code_by_hash` panics) is not the node's database;
  the body depends on the database only through its error type and the `code_by_hash` call, which the
  relocation binding maps to the node's 0x43c8ec0 (labelled HyperEVM EvmDb::code_by_hash_ref). The node's
  database type and the crates that hold the copies are unknown.

## Files

harness/ (Cargo.toml, Cargo.lock, src/main.rs, up/, dn/), verify.py (spec), rebuild_match.py (shared comparator,
copied unchanged from RE-011-i3921-revm-host-sstore-2977910), control_share_generics.py, records.json, bodies.bin,
offline.log (commands and outputs behind every number above), MANIFEST.sha256.

Reproduce: python3 -B research/work-items/RE-011-node115-revm-load-account-optional/verify.py --rebuild --self-test
