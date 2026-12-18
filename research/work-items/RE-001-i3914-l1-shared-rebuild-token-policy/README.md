# RE-001 #3914: token registration spec policy before ID encoding

- Component: l1-shared; Linux x86-64 hl-node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `32d4ba6fa`, branch `codex/verified-round5-40`. Final main refresh: `b63d78672`; no intervening commits changed the token-ID or l1-shared Rust paths.
- New independently authored Rust: `src/node115-token-id/name-gate/src/policy.rs`, exported by that existing crate; four new integration tests.
- Status: bounded semantic recovery plus a complete constant-string helper instruction comparison. No gate or full registration/identity claim.

## Distinct missing behavior

The original token-ID derivation packet left decimals, bootstrap tokens and
canonical-name/deployer checks unimplemented. The later
`RE-010-node115-part-l1-shared-05-proof` implemented the duplicate-name scan
starting at `0x3c48ec1`; its README explicitly leaves these preceding checks open.
This increment reconstructs the contiguous preceding spec phase
`0x3c48c4c..0x3c48ec1` (629 bytes), with all six error outcomes and lazy canonical
owner lookup. It also freshly builds the full first-token name producer.
Prior worker-40 token-pair and ABI-flatten commits were inspected in `git log
--all`; neither implements this policy. No prior evidence is changed.
The parent token-ID lib is manifest-pinned, while the existing name-gate lib is
not; the implementation is therefore exported from name-gate.

The public `validate_spec_policy` starts **after** the existing-asset gate and
stops **before** the duplicate-name/index/ID gates. It accepts a valid optional
20-byte deployer and a one-shot callback representing the lookup result. This
interface does not claim the native container ABI or a complete registration.
The existing `register_with_names` remains a separate later phase.

## Original observations

All addresses are linked ELF VAs. Actual `.eh_frame` records bound the containing
caller at `0x3c48b40..0x3c49212` (1,746 bytes) and the first-name helper at
`0x421b150..0x421b192` (66 bytes). Replay authenticates the entire ELF, decodes
both full FDEs, checks all direct jump destinations, and stores the caller CFG
and full body digests in `records.json`. `observations.asm` keeps instruction
bytes for the selected phase and complete helper, with no trailing spaces.

- State qword `+0x28` is the index/count. Nonzero values require `szDecimals <= 5`
  before testing `weiDecimals >= szDecimals + 5`; the addition cannot overflow
  after that first check. Index zero bypasses both checks.
- Exact name `HYPE` plus a present deployer rejects before bootstrap checks.
  The Rust option models valid native tag bytes 0/1, not arbitrary malformed tags.
- Index zero calls slot `0x64e9668`, whose RELATIVE relocation resolves to
  `0x421b150`. That helper allocates four bytes and stores `55 53 44 43` (`USDC`).
  Both decimals must equal 8, and name length and byte comparison must match.
- Index one requires exact `PURR`, after the nonzero-index decimal checks.
- At later indices, exact `PURR`, `USDC`, `USDT`, `USDH`, `USD`, prefix `HL`, and
  prefix `HYP` except exact `HYPE` go through the owner lookup. Comparisons are
  bytewise, case sensitive; short strings are guarded before loads.
- The lookup at `0x3c48e3b` calls `0x3cc6780` with state+`0x2a8` and the complete
  TokenSpec stack address. It executes even when the deployer is absent. A null
  lookup, absent deployer, or unequal 20-byte payload rejects. SIMD comparisons
  combine the first 16 bytes and final four bytes and require mask `0xffff`.
- All successful branches converge at `0x3c48ec1`, before duplicate-name scanning
  and token-ID derivation. Error strings are read afresh from the ELF and checked.

Names and the semantic callback interface are inferences from these accesses;
record layout, ownership and the implementation of `0x3cc6780` remain outside
this recovery. The seed catalogue is empty. Existing catalogue ranges were
checked for overlap: no registered window covers `0x421b150`. The duplicate-name
scan is explicitly reused as context, not new work or coverage.

## Build and comparison

Rust 1.95.0 (`59807616e`, LLVM 22.1.2), Linux x86-64, release opt-level 3,
ThinLTO, default release codegen units and overflow setting, `-C save-temps`;
locked local dependencies, offline, maximum two jobs. Capstone 5.0.7 and
pyelftools 0.33 perform static decoding. MIT authored code; existing dependencies
retain their licensing. No captured executable or instruction emulator is run.

`first_token_name()` compiles to the same complete 66-byte extent, with 58/58
non-relocation bytes equal. Its two actual R_X86_64_GOTPCREL operands at offsets
11 and 62 (addend -4) account for the other eight bytes. No opcode, immediate,
branch, padding or instruction-length mask is used. The byte following the FDE
is `int3` padding and is excluded by the actual FDE, not by trimming a mismatch.
Two independent output directories produced the same compiler bytes/relocations.

**Callee identity remains open:** the compiler object references `malloc` and
Rust `alloc::raw_vec::handle_error`; target slots `0x64df480` and `0x64df498`
resolve to `0x6355830` and `0x141e264`. The comparison records these targets but
does not equate their implementations or claim allocator/failure-path closure.
This is one complete instruction match with relocations excluded, zero complete
raw-equal bodies, and zero newly established closed call chains. The larger
policy is semantic Rust reconstruction, not a compiler identity claim.

The ordinary non-LTO library build produced 77 bytes against 66, retaining an
allocation-shim call and explicit alignment argument. `nonlto-mismatch.json`
keeps its full bytes, relocations and exact build command. It is not normalized
or counted as a match. An initial generic object scanner exited 1 while reading
test objects; focused ELF extraction replaced that inspection step. Both actual
builds and tests succeeded; this tooling failure is not a test failure.

## Replay and checks

From repository root, without arguments and without rewriting tracked files:

```sh
python3 research/work-items/RE-001-i3914-l1-shared-rebuild-token-policy/replay.py
```

Outputs go only under ignored `work/`. `POLICY_TARGET_DIR` can select a separate
build directory. Replay builds/runs only authored Rust tests, checks source
hashes, target digest/FDE/CFG/operands/strings, and compares fresh compiler output
with retained records. The explicit `--record` option was used only when creating
this new packet; ordinary replay never regenerates evidence.

Four new tests cover 262,144 decimal/index combinations (all u8 pairs at indices
0, 1, 2, u64::MAX), exact and prefix name boundaries including UTF-8/NUL and
case negatives, all 20 single-byte owner mismatches, missing owner/deployer,
lookup invocation order, and error precedence. The four prior crate tests also
pass. Five comparator controls reject changed instructions, a missing relocation,
an extended source body, a changed target literal, and a wrong artifact digest.
These are static-evidence integrity controls and authored-code tests, not observed
execution results from the captured node.

`validation.txt` records baseline/final checks. Full suite and catalogue changes
remain coordinator-owned. No full-component denominator or gate change is requested.
Next: recover `0x3cc6780`'s complete TokenSpec-keyed lookup and connect its native
value projection to this callback before claiming the canonical-owner dependency
is reconstructed.
