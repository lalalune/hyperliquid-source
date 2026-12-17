# RE-010 #3920: recover the validator disabled-state operation

- Component: dex-registry. Target: Linux x86-64 hl-node #115,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `8409173c6cb66551396240d752e8c47772b1df9b`.
- Independently authored Rust: `DexRegistry::apply_validator_disabled` in
  `src/dex-registry/src/registry.rs`; tests in
  `src/dex-registry/tests/validator_disabled_state.rs`. MIT, existing crate and lockfile.
- Gap: the existing general setter could change a byte, but did not implement
  this named operation's guards, range collection, or downstream call ordering.
  No gate or whole-function identity claim.

## Prior work and scope

The earlier `RE-010-node115-dex-disable-precedence` ends by identifying the
separate 2/0 writer as a next question. `RE-004-action-dispatch-115` and
`RE-004-quantity-name-dispatch-115` already describe its selected arm in Python;
`RE-004-node115-pdi-range` establishes the range helper. This increment **reuses
those discoveries**, rechecks the actual #115 bytes, and supplies the missing
Rust operation and regression controls. It does not claim a new writer discovery.
Catalogue screening found no compiled window enclosing these three dispatcher
copies; `research/catalogue/seed-candidates.json` supplies no inferred seeds.

The ordinary deployer `disableDex` operation is different: its early disabled
check rejects nonzero states. This operation has no such check in the selected
arm. The name `validator` is inferred from its write of the serializer-backed
`ValidatorDisabled` tag. The enclosing caller's authorization remains unknown;
the new method explicitly requires an already-admitted operation.

## Original observations

Coordinates are ELF VAs; `observations.json` retains file offsets, FDE bounds,
selected raw bytes/disassembly and hashes. Only selected normal paths are
claimed, not all seven dispatcher arms or unwind cleanup.

- Enclosing FDE `0x2913750..0x2914169`; raw tag
  `0x8000000000000010` selects table `0x5fd4bc[3] -> 0x2913979`.
- `0x2913979..0x29139a9`: byte length at action+0x18 must be below 101;
  failure reports `0x158`. This precedes lookup or mutation.
- `0x2913ad2..0x2913b28`: flag from action+0x20, name pointer from +0x10;
  descriptor is context+0x7c0. GOT `0x64e6c18 -> 0x446b070` is the existing
  mutable name lookup. Lookup failure is propagated. On success, the parent
  niche at row+0x378 equal to `i64::MIN` rejects Main with `0x156`.
- `0x2913ea4..0x2913f48`: a true flag writes **2** at row+0x468, then passes
  `{row, 0, [row+0x10]}` to `0x22b3160`. A false flag writes **0** and jumps
  directly to success. Neither branch reads the previous byte or adjacent `m`.
- Range helper FDE `0x22b3160..0x22b3298`: collect
  `10000 * [row+0x50] + i`, `0 <= i < count`, with unsigned multiplication and
  addition overflow branches. Zero count does not read/multiply the stored PDI.
  Allocation size/failure and cleanup remain outside the Rust behavior claim.
- After collection returns, `0x2913f20..0x2913f3a` calls `0x2bee760(context,id)`
  for each collected word in order. No result gate follows that call. Success
  is `0x1a2` at `0x2914006`; enabling never calls the range or halt helpers.

The same row+0x468 serializer join is independently established in
`RE-007-node115-hip3-disabled-state-writer`. The registry's separate `m`,
timestamps and reserve counter must remain unchanged by this operation itself.

## Rust contract and tests

The integrated API performs the byte-length/name/Main guards and the state
write, then materializes the asset vector before calling the halt continuation.
`asset_count(&C)` supplies the native clearinghouse count at +0x10; stored
`slot.pdi` supplies +0x50. These are explicit adapter premises because `C` is
opaque. The halt callback represents the external operation; its implementation
is not replaced by a fake success result. No method is wired into action ingress.

Tests cover 48 combinations (four prior states, two `m` values, two flags,
counts 0/1/3); exact 100/101-byte and UTF-8 boundaries; absent name and Main;
stored PDI differing from lookup index; mutation after the first callback;
zero count with maximal PDI; maximum valid final asset ID; multiplication and
addition overflow. The latter occurs after the state write but before **any**
halt callback. Host panic is used for arithmetic failure, not a claim of native
panic text/ABI or allocator equivalence. Valid nonempty registry and stable row
fields during collection are premises; empty-registry native unwrap is excluded.

Four deliberately wrong Rust candidates must fail behavioral tests (inclusive
name limit, wrong disabled tag, lookup index instead of stored PDI, wrapping
multiplication). Static corruption controls reject every one-byte change in
the retained windows. These controls validate bounded evidence and tests,
not a full target-vs-reconstruction execution comparison.

## Reproduce and results

Run from repository root, offline, with at most two compiler jobs:

```sh
make doctor verify >work/worker38/doctor-verify.log 2>&1
make reproduce >work/worker38/reproduce.log 2>&1
python3 -B research/work-items/RE-010-i3920-dex-registry-rebuild-validator-state/replay.py --rust
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/dex-registry/Cargo.toml
```

`offline.log` retains static checks, debug/release results, deterministic
rlib digest from two scratch builds, and semantic mutant results. `checks.log`
records tool versions and repository/focused verification summaries. The
captured node is read only; no captured instructions are run or emulated.

Raw compiler-byte equality, relocation-qualified implementation equality and
complete FDE reconstruction are **unmeasured**. No masks are used and no bytes
are transplanted. Remaining gaps: upstream authorization, the halt callee's
full effects, native allocation/unwind behavior, integration with action
execution, persistence and whole-ELF identity. Next: establish the caller
contract and connect this operation only after authorization and halt semantics
are recovered.
