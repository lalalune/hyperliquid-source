# RE-005 #3929: counted rows and optional-payload state writer

- Component: serialization; worker 4, round 8. No gate change.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `120f09890` (full revision in validation.json).
- Pre-commit fetch: `bbd8cc95f37f919e20dd2ab3cdd61108fdebb468`; no incoming
  edits to owned files or mentions of this target body. No merge/rebase/push.
- Complete FDE, ELF virtual addresses: `0x4e09fe0..0x4e0a1f6`, **534 bytes**.
- Result: independently authored outer wire encoder and **494/494 bytes equal
  outside ten call relocations** in a native-layout Rust candidate. Unlinked;
  no raw identity, helper closure or whole-component completion claim.

## Selection and provenance

The preceding worker packet recovered the twelve-tag writer at `0x542cc40`.
Its higher-address callees already have comparisons: the reserve backend,
scalar/fixed32 writers, ForwardFrame writer, and nested row-slice writer.
The next unresolved substantive direct callee is this state writer. Prior
size-frontier evidence covers its size-counting twin `0x4e09dd0`; the varint
buffer packet mentions this caller but does not reconstruct its complete body.
Current registry, packet READMEs, Rust paths, own prior commits and `git log --all`
were checked. The seed catalogue explicitly has no inferred-address seeds.
Pending worker patches to forward.rs and the container-codec crate are untouched.

New MIT production code is `src/bincode-fork/src/state_record.rs`, exported
from the existing crate. No dependencies or manifest changes. `model.rs` and
`probe.rs` adapt the repository's MIT size-frontier-wave1 harness: a real
Vec-backed writer replaces the size writer, and the option/inner choice are
inlined. Nested helper bodies remain labeled interface stand-ins inherited
from that comparison model. They are not recovered schemas or target code.

## Observations

`target.asm` contains the entire FDE with instruction bytes, including both
reserve branches and all error returns. `observations.json` binds its hash,
all direct calls and local branch destinations, eight distinct callee FDEs,
and an incoming call decoded within the full caller FDE. No target execution,
emulation, signing, keys, chain actions or external services are involved.

The incoming call at **0x542cd16** in `0x542cc40..0x542cfc0` reaches this body.
The writer receives a record and encoder, then performs this sequence:

1. u64 at record+0x90 through `0x5822910`.
2. Count at +0x10 through the same varint helper; rows from the pointer at +8,
   stride **32**, each delegated to `0x542c880`. Empty sequences skip the loop.
3. Field at +0x18 through `0x5b56bf0`, then field at +0x98 through `0x542d2c0`.
4. Word at +0x30 equal to `0x8000000000000001` writes presence octet **0**.
   Otherwise write **1**, then dispatch: word equal to `0x8000000000000000`
   delegates pointer +0x38 to `0x5200b30`; other valid present layouts delegate
   pointer +0x30 to `0x5826990`. **No additional alternative tag is written.**
5. Tail at +0x50 through `0x582bf00`, then return success discriminant **8**.

Every fallible call is checked before later fields. Errors copy the returned
payload and terminate the sequence. The two inline presence writes reserve one
byte only when length equals capacity, using `0x5963a10` with additional,
alignment and element size all one. This body has no indirect calls or external
data relocations: both niche values are immediate operands. Native validity of
arbitrary fabricated enum layouts is not asserted.

## Implementation and comparison

`StateRecord` is a borrowed, generic outer codec. `PresentPayload::At38` and
`At30` are descriptive alternatives; they emit the selected supplied encoder
without an extra enum tag. All fields retain target write order and first-error
propagation. The implementation intentionally delegates nested schemas, supports
sizing and writing through existing EncoderImpl, and validates standard
little-endian varints. Native ownership/ABI and other configurations are not
covered by production tests. No application meaning is assigned to the scalar.

Two fresh native-layout builds with rustc 1.95.0, edition 2021, opt-level=3,
overflow checks, four CGUs and ThinLTO reproduce the same **534-byte** body and
ten `R_X86_64_PLT32` relocations. `compiled.hex` is unmodified compiler output.
`comparison.json` preserves every original symbol, offset, type and addend.
Only the ten four-byte displacement operands are excluded from byte equality:
**494/494 unmasked bytes equal; 504/534 raw bytes equal; raw identity false**.
All ten source call roles correspond in order to actual target destinations,
whose complete FDE extents and hashes are checked. No placement, target-derived
patching, truncation, padding or synthetic bytes are used.

Nested comparison stand-ins validate call-interface correspondence only. Their
bodies are not claimed equal. The production borrowed type is distinct from the
native-layout candidate and receives no machine-code identity credit. Exact
call placement, nested helper semantics, native allocator, unwind records and
caller integration remain open. The initial candidate left the option outlined
and measured 353 bytes; making the observed option/choice inline yielded the
complete 534-byte correspondence. The initial mismatch was not called equal.

## Reproduce and results

From repository root, with installed offline rustc 1.95.0, Python, Capstone,
pyelftools and GNU binutils:

```sh
make doctor verify > work/round8-4/doctor-verify.log 2>&1
make reproduce > work/round8-4/reproduce.log 2>&1
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-state-option-writer/replay.py
CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR=work/round8-state-option/cargo \
  cargo +1.95.0 test --offline --locked --jobs 2 \
  --manifest-path src/bincode-fork/Cargo.toml
```

No-argument replay compares committed records and writes builds only under
ignored work/. `--record` is explicit evidence regeneration. Compilation is
sequential; Cargo is capped at two jobs. The target is parsed only; executed
programs are newly compiled authored checks. Exact versions are in tools.json.

- Target SHA-256, full FDE/CFG, incoming edge and all ten call bindings pass.
- **494** single-byte corruptions outside relocation masks and **10** altered
  target call operands are rejected independently of the whole-file hash guard.
- Debug and release each pass **168** literal wire fixtures and **606** injected
  first-error controls: absent and both present alternatives; scalar boundaries
  250/251, 65535/65536, 2^32 and u64::MAX; row counts through 65536; retained
  destination prefix; vector output and sizing parity. Leaf fixtures check
  routing/order and do not claim the nested native schemas.
- Five compiled production mutations are rejected: wrong scalar, missing count,
  wrong presence, extra inner tag and ignored delegated error.
- `make doctor verify`, `make reproduce`, no-argument replay and existing crate
  tests (**108**) pass. A separate relocated source/target fixture under work/ with fresh
  Cargo output also passes the no-argument replay, confirming path independence.
  Full repository suite/catalogue remains assigned to the coordinator.

`offline.log` and validation.json retain the exact check outcomes. No gate or
shared registry edit is requested. Next: replace the nested comparison stand-ins
with qualified helper implementations and resolve call/unwind placement before
claiming native identity or connecting the recovered outer record to its caller.
