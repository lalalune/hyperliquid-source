# RE-010 #3925: redistribution scalar compiler lowering

Component: vaults. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Authored evidence/checks: MIT. Existing independently authored Rust is compiled
unchanged from `src/node115-vault-redistribution/lib.rs`; no target bytes become
implementation. No gate or shared registry changes.

## Question and overlap

Does the existing scalar reconstruction's *actual optimized machine code*
preserve the native arithmetic/guards, and what prevents treating it as an
identity match? The earlier `RE-001-node115-vault-redistribution` packet supplies
static semantics and the exact-rational fixture, but no compiled comparison.
`RE-001-node115-vault-weight-update/packed-writeback` covers logical map writes,
explicitly excluding compiled matches. The current byte registry has no window
starting at `0x44ad9e0`. Vault identity batches 1–7 and the registered vault
implementation paths were checked; their nearby windows do not cover this FDE.
`research/catalogue/seed-candidates.json` has an empty `items` array on this base;
`research/catalogue/components.json` lists the scalar crate under vaults.

The remote pull stayed silent and, when interrupted, reported
`fatal: fetch-pack: invalid index-pack output`. A separately bounded
`timeout 45s git fetch origin main` returned 124 with no output. A final shallow retry failed with exit 128:
`Unable to create .../.git/shallow.lock: File exists.` The lock was left
untouched. Consequently
this overlap check is against the supplied base, not verified latest main.
Coordinator synchronization/review remains required.

## Observations

`comparison.json` retains the complete compiler instruction rows, compact
original scalar windows, literal xrefs, call sites, hashes and controls.
Addresses are ELF VAs, not file offsets or rebased analysis addresses.

* Rust 1.95.0 / LLVM 22.1.2 emits one **184-byte** STT_FUNC, exactly filling its
  function section. Two independent object builds are byte-identical. There
  are **four R_X86_64_PC32 relocations**, all with addend -4, to binary64
  constants 1e6, 1e-7, 1e-15 and positive infinity. Each relocation is checked
  against its decoded RIP-relative operand and the actual constant bytes.
  No compiler helper calls or fused multiply-add instructions occur.
* Actual `.eh_frame` decoding gives native FDE
  **[0x44ad9e0, 0x44ae31f)**, **2,367 bytes**. The complete native body is hashed
  and decoded; all **19 call sites** are recorded (13 direct and six
  RIP-indirect). All six indirect slots resolve through target RELATIVE
  relocations. This resolves addresses, not the callees' behavior.
* Seven native RIP-relative xrefs bind the four constants to the arithmetic.
  The denominator/prior conversions at `0x44add10..0x44add41`, collector
  multiply at `0x3dda373..0x3dda398`, selected increment at
  `0x44ade42..0x44ade57`, and ratio guard/store at
  `0x44adff4..0x44ae04b` are retained as separate instruction-aligned windows.
  The multiply is inside collector FDE `0x3dda220..0x3dda5ae`, reached through
  `0x44ade1e -> 0x3bcc440 -> 0x3dda220`; the existing static verifier checks
  that handoff. These windows are **not concatenated into a fake function**.
* The compiler preserves saturated integer addition, the positive clamp,
  separate divisions and multiplication, conditional selected addition, and
  the strict numerator floor. It delays denominator conversion until after
  the numerator-floor test, unlike the native collection-level scheduling.
* The source's final `quotient.is_finite()` lowers at offset `0xa4` to
  `ucomisd xmm1,[positive infinity]`, with equality/unordered branching to
  positive zero. The native loop uses the same comparison at `0x44ae037`,
  with the opposite branch polarity because its fallthrough writes zero.
  No absolute-value/nonfinite classifier remains at either final check.

## Interpretation and comparison limits

After the guards the numerator and denominator are positive and finite;
therefore the quotient is positive finite or positive infinity. This explains
why the compiler can narrow the general Rust finite check to the native
positive-infinity comparison. It does **not** authorize substituting this
check for a general finite test on arbitrary negative or NaN inputs.

The raw comparison is **unequal extent: 184 versus 2,367 bytes**, with both
whole-body hashes retained. The scalar API is a projection of computations
spread across the native map traversal and its collector, not an ABI-compatible
replacement for the enclosing function. No truncation, padding, byte patching,
normalization masks, aligned-byte percentage, or identity credit is used.
The compiler object is retained unchanged in `compiler-object.bin`.

The native prepass, diagnostics, allocation, iteration, entry lookup, writeback,
cleanup and unwind calls have no counterpart in the scalar object. Native
callee bodies, collections, vtables, storage, whole-ELF identity and runtime
floating environment remain unclosed. Normal returning helpers and IEEE
binary64 nearest/ties-to-even with gradual underflow are inherited premises.
Floating exception flags and ordering are not modeled. No captured code was
executed or emulated.

## Reproduce and verification

Run at repository root, Linux x86-64, rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33; GNU objdump 2.42 was used for spot inspection.
No package downloads; at most two build jobs. The replay records exact rustc
arguments and source/object/body hashes. For these RIP-memory instructions it
validates the four trailing displacement bytes from instruction size and
operand position: Capstone 5.0.7 reports `disp_size=2` for `ucomisd` even though
the encoded displacement is four bytes.

```sh
p=research/work-items/RE-010-i3925-vaults-rebuild-scalar-codegen
python3 "$p/replay.py"
python3 research/work-items/RE-001-node115-vault-redistribution/verify.py
python3 research/work-items/RE-001-node115-vault-redistribution/rational-reference.py
CARGO_BUILD_JOBS=2 cargo test --offline --locked --manifest-path src/node115-vault-redistribution/Cargo.toml
CARGO_BUILD_JOBS=2 cargo test --offline --locked --release --manifest-path src/node115-vault-redistribution/Cargo.toml
make doctor verify
make reproduce
sha256sum -c "$p/MANIFEST.sha256"
```

`--write` on replay regenerates only this packet's comparison/object. Normal
replay requires exact equality with both retained files. Builds are sequential
and transient objects go under `work/worker30/codegen`.

Results: replay passed, including **10/10 corruption controls** (saturation,
selected branch, strict floor, quotient branch, each of four constants,
relocation addend, and native floor branch). Controls bypass whole-body hashes
and independently fail arithmetic/relocation checks. Existing static verifier:
183 facts and 28 rejected controls. Debug and release: seven tests each,
including 18,432 exact-rational cases per profile. Independent oracle
regeneration passed with its five known non-equivalent arithmetic controls.
`make doctor verify` and `make reproduce` passed. Full suite/catalogue checks
are left to the coordinator as instructed. `validation.log` retains compact
actual output and hashes of verbose logs under `work/worker30`.

Next: recover a complete native collection/entry implementation with its ABI
and helper closure before attempting a complete `0x44ad9e0` identity comparison.
