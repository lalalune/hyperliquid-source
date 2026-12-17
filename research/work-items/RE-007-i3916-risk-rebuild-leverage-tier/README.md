# RE-007 / #3916: borrowed tier lookup by leverage

Component: risk. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `32d4ba6fa2cf17f1b34236bc2c0768b15e0d7b8d`.
Independent MIT Rust implementation in
`src/clearinghouse/src/margin_tiers.rs`, existing clearinghouse crate.
No gate or shared registry change.

The new `TierTable::tier_for_leverage` reconstructs the complete borrowed
lookup at **0x38b4f80..0x38b52ff (895 bytes)** for both ordered VecDeque
and BTreeMap storage. The compiled function is **882 bytes**: this is a
retained complete-extent mismatch, not a function identity claim.

## Distinct work and scope

Latest main's `RE-010-node115-exchange-perp-trade-limits` already describes
the reverse-leverage selection and models it over decoded slice tiers in
`src/exchange/src/perp_trade_limits.rs`. This packet does not claim discovery
of that rule. It adds the missing independently compiled native-container
helper, its borrowed-row API, internal-tree and wrapped-ring controls,
and all four compiler relocation bindings. The clearinghouse helper was
absent on the base. Its Rust caller is not wired into exchange by this change.

`git log --all` and the risk catalogue/empty seed catalogue were checked.
Worker 24's earlier margin-operands, range-ABI and tree-data packets address
maintenance/backstop and range construction, not this helper. They are
unchanged. The component's units, account aggregation, margin modes and
full identity remain wider requirements than this lookup.

## Static observations

All addresses below are original ELF virtual addresses. The replay validates
the complete FDE extent, complete instruction decoding and every direct
branch destination. `instructions.txt` retains all instruction bytes for
this bounded function, the complete compiled body and the caller excerpt.

- Table +16 is the borrowed storage pointer. The storage discriminant
  selects the flat deque or tree representation already used by first-tier.
- The tree path walks backward from the rightmost entry, ascends parent
  links and descends right children. Node fields +0x160, +0x1c0, +0x1c2
  and +0x1c8 describe parent, parent index, length and child edges.
  Values have stride 32 with the leverage byte at +24.
- `cmp esi, ebp; jbe` at 0x38b4fdc compares a **32-bit unsigned request**
  against the zero-extended leverage byte. The flat path has the same
  unsigned comparison at 0x38b52ac and 0x38b52d0. Equality qualifies;
  truncating a request to u8 would be wrong.
- Flat rows have stride 40. Reverse traversal consumes the second span
  before swapping to the first span. The returned pointer advances from
  the tuple's key to its value (+8). Exhaustion returns null. It does not
  itself fall back, allocate, divide or calculate margin.
- Caller 0x447fe90 loads the requested leverage at 0x447ff6c and invokes
  slot 0x64e9500 at 0x447ff7b. ELF RELATIVE relocation binds it to
  0x38b4f80. The null-only fallback at 0x447ff91 invokes slot 0x64e94f8,
  bound to first-tier 0x38b4e20. The excerpt and enclosing FDE are checked.

Inferred name: `tier_for_leverage`. The implementation assumes valid Rust
containers with flat entries ordered by key. Leverage monotonicity is not
required by this helper; reverse search still chooses the last eligible
entry when leverage values are nonmonotonic. NonZeroU8 reflects the existing
TierRow contract; malformed native memory is outside the API.

## Compiler comparison and dependencies

Rust 1.95.0 / LLVM 22.1.2; edition 2021, opt-level=3,
overflow-checks=on, codegen-units=16, emit=obj. Exact compiler version,
flags, source/body hashes, complete target extent, CFG edges and relocation
records are in `comparison.json`. Two fresh builds produce identical whole
objects. Both source symbol and source FDE cover the entire 882-byte body.
No assembly, target-byte insertion, placement patch, truncation or mask is used.
`source.hex` preserves the unmodified compiler bytes.

The compiler emits two PC32 panic Location relocations and two GOTPCREL
calls to `core::option::unwrap_failed`, each with addend -4. The Locations
bind to 0x646ebf0 and 0x646e170: path bytes and length 95 agree exactly,
as do line/column 546:52 and 166:35. Target slot 0x64df830 resolves to
0x1680c10; its FDE is recorded. These are standard-library tree-iterator
invariant failures, not ordinary lookup misses. The panic body's identity,
linker placement and unwind integration remain unproved. There are no
normal-path out-of-line callees in the compiled helper.

One compared whole function: 0 raw-equal, 0 normalized-only, 1 extent
mismatch. No aligned-byte percentage is assigned across unequal extents.
The target duplicates a tree traversal block where the candidate joins
control flow, and register allocation also differs. No complete CFG
semantic-equivalence certificate or target differential execution is claimed.

## Replay and controls

From repository root, without arguments and without rewriting tracked files:

```sh
python3 research/work-items/RE-007-i3916-risk-rebuild-leverage-tier/replay.py
CARGO_TARGET_DIR=work/worker24-round5/cargo cargo +1.95.0 test \
  --manifest-path src/clearinghouse/Cargo.toml --offline --locked -j 2 \
  --lib margin_tiers
make doctor verify
make reproduce
```

The replay compiles and runs only independently authored Rust, never the
captured node. Seven tests pass, including four existing layout/first-tier
controls. Three new tests perform 4,840 lookup checks: all request values
0..257 plus wide u32 boundaries; empty, singleton, 3/11/12/64/256/1024-row
flat/tree containers; every ring head for sizes 1/3/12/65; equality,
missing matches, nonmonotonic leverage, largest u64 keys and pointer identity.
An independent forward fold checks the returned borrowed row. These are
reconstruction tests, not evidence of running target behavior.

The static checker accepts the original before rejecting ten mutations to
field loads, width/register comparisons, inclusive branches, tuple stride,
returned-pointer adjustment and panic call displacement. Whole-artifact
hash validation is separate. `validation.txt` records actual check results.
Initial development failures were a probe relative-path error and a source
Location string reader that omitted the relocation addend; both were fixed.
The earlier branch-local iterator candidate was 919 bytes. The final 882-byte
candidate still fails exact identity and that negative result is preserved.

Next: establish the original code-generation conditions or independently
certify the differing tree CFG, then close panic/unwind integration. No
whole-risk, account-margin or whole-node completion credit is requested.

## Historical input

The archived module in `baseline-margin-tiers.rs` is byte-identical to
`src/clearinghouse/src/margin_tiers.rs` at `b659f4b9ef`. This replay builds the
original 882-byte mismatch from that input. The adjacent
`RE-007-i3916-risk-rebuild-integrated-leverage` comparison tests the current
production code. The raw baseline and its negative finding remain unchanged.
