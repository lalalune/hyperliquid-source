# RE-010 #3924: referrer-row destruction

- Component: action-dispatch, shared Rust collection drop specialization.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Snapshot and exact selected catalogue record: `inputs.json`.
- New target: complete FDE **0x4535f30..0x4535feb (187 bytes)**.
- Result: independently authored owned Rust recovery, **unmatched** compiler
  comparison. No gate, registered-byte credit or whole-handler identity claim.

## Selection and ownership

The supplied coordinator snapshot was clean. Checked the action-dispatch source
allocation, seed catalogue (no address seeds), referral-code parent/index/wrapper
packets, all byte-window shards and available residual-census references. The
selected function had no registered comparison; the residual census explicitly
listed its missing harness body as a blocker for `0x4548960`; most direct referral-core
callees already did. The previous code-search recovery is not repeated.
`inputs.json` preserves the focused helper record rather than pinning mutable
whole registries. No existing source or prior packet is modified.

Replay verifies these actual call edges and their enclosing FDEs:
`0x3c1941c` and `0x3c19665` in registration/modification core call referrer
entry `0x3ccb770`; entry calls deque cleanup `0x458fc90` at `0x3ccb9a0`;
cleanup calls this row destructor at `0x458ff7c` and `0x458ff9c` in its
unwind cleanup continuations. This is a focused ownership chain, not an
all-caller census or exclusive first-party ownership assertion.

## Reproduce

From repository root, Linux x86-64, Python with pyelftools and Capstone,
rustc **1.95.0**, binutils (exact versions in comparison.json):

```sh
make doctor verify > work/w18-doctor-verify.log 2>&1
python3 research/work-items/RE-010-i3924-action-dispatch-rebuild-referrer-drop/replay.py
sha256sum -c research/work-items/RE-010-i3924-action-dispatch-rebuild-referrer-drop/MANIFEST.sha256
git diff --check
```

No arguments required. Replay writes only ignored work/w18/referrer-drop-replay;
`--record` is an authoring-only output update. Builds are sequential, offline,
with edition 2024, opt-level 3, codegen-units 1, default unwind, and explicit
path remapping. Two complete objects must agree. Debug and optimized test
executables run only authored Rust. Captured code is only parsed/disassembled.
Only this packet and the authenticated artifact are required; no historical git
objects, sibling packets, Cargo registry, machine-specific paths or network.

## Original observations

Addresses are linked ELF VAs. pyelftools checks actual .eh_frame bounds;
Capstone decodes every original instruction and validates internal jump targets.
`original.tsv` is the complete bounded body. No output bytes are transplanted.

1. Row+24 holds code capacity. Nonzero capacity calls the release slot using
   row+32 pointer, capacity size and zero flags. Row+40 length is not read.
2. Row+48 selects history. NEG overflow recognizes exactly `1 << 63` as tree;
   compact zero capacity returns, otherwise release receives row+56 pointer,
   capacity times **32**, and zero flags. This is capacity, not live row count.
3. Tree root is row+56, height row+64, count row+72. A nonnull root initializes
   two iterator edges `(tag=1, null, root, height)` and the count. Null root
   initializes absent tags and zero count; inactive payload words are not read
   by this wrapper and need not be initialized by the native code.
4. `0x4535fd6` directly calls **0x3905a40** until the first output word is zero.
   The final zero-producing call also occurs for an empty tree. The existing
   focused catalogue record identifies this callee as Rust alloc dying_next;
   replay separately authenticates its complete 938-byte native FDE.
5. Release call `0x4535f49` and tail jump `0x4535fac` both use slot
   **0x64df4a0**, an actual R_X86_64_RELATIVE relocation to **0x635de30**.
   Replay hashes that complete callee too. This does not prove allocator identity.
   There are no other outgoing edges, vtables or static data references in the
   selected row body. Key/padding and the last three scalar words are untouched.

## Independent Rust and comparison

`probe.rs` uses an owned String and a tree/compact enum of real BTreeMap and
VecDeque collections, with 20-byte history keys and three-u32 opaque values.
A repr(C) carrier gives the native 104-byte row offsets. Its first 24 bytes
represent the 20-byte outer key plus padding, not a recovered 24-byte key type.
The compiler generates the complete drop_in_place<Row> function; no callbacks
replace tree traversal in this candidate. Standard library code is licensed
public Rust, not inferred unlicensed source. Original nominal type names are
unknown. Carrier fields and enum variant order are inferred layout choices.

The comparison-only allocator forwards deallocation size and zero flags to
an unresolved `release` symbol. Its allocation half is System and is **not a
runtime-compatible allocator reconstruction**; this profile is never executed.
Tests select a separate System-backed allocation ledger. Production integration
requires resolving the real allocator ABI and implementation.

The full candidate is **219 bytes vs 187**, with two release GOTPCREL fields
and two PLT32 fields referencing the emitted dying_next definition (the native
body has one loop call). All relocation offsets/types/addends and full-body
hashes are retained. Stack layout, loop peeling and CFG differ. No operands
are masked, placed or patched; no aligned percentage is reported. The emitted
helper is compared separately by complete extent and remains unmatched too.
Its earlier registered source comparison is context, not proof for this build.

Negative trials remain in comparison.json: an explicit raw-ABI candidate
(`abi_candidate.rs`, 227 bytes), opt-level 2, size optimization and disabled
loop peeling. The initial compact-first enum also emitted 219 bytes. LLVM
rejected `-enable-loop-peeling=false` as an unknown option; the documented
`-unroll-allow-peeling=false` was then tested and did not fix the mismatch.
No failed result is credited as a match.

## Checks and limitations

Each debug/optimized run exercises **1,120** owned fixtures: compact/tree,
lengths 0/1/2/10/11/12/31/32/63/64/65/127/128/1024, wrapped heads, code lengths
0/1/100/101/4096, empty reserved and unreserved allocations. The ledger checks
all allocations are freed exactly once with matching sizes, code is freed
first, and opaque key/counter fields stay unchanged. Tree fixtures use actual
Rust allocation/traversal, not synthetic iterator callbacks. They are not
native differential execution or unwind-injection tests.

Thirty instruction facts plus both allocator edges each reject an independent
one-byte corruption with outer digest checks bypassed. Three compiled Rust
mutations (skip code, skip history, reverse destruction order) must fail the
ledger fixtures with exit 101. Tests do not execute malformed native pointers.
Initial replay rejected unnamed ELF section symbols in relocation records;
recording their actual section names fixed the comparator, without dropping
relocation checks. The complete replay was rerun after this correction.

Valid owned containers, readable UTF-8 code, unique ownership and normally
returning allocator operations are assumed. Native parent cleanup/unwind,
allocator failure, helper equivalence, CFI/LSDA equivalence, original nominal
layouts and whole-handler integration remain open. No inventory/literal
interpretation changed; make reproduce is not applicable. Full-suite/catalogue
work remains with the coordinator. Next: resolve the emitted iterator's CFG
and allocation differences before claiming this destructor's native identity.

Final root and isolated-path replays passed; concise output is in
`validation.txt`. `make doctor verify` passed (10,842 manifests), followed by
packet manifest checks and `git diff --check`. Only this new packet changed.
