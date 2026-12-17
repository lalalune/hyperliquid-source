# RE-004 #3908: byte-reserve adapter and ownership transition

Component: assets quantity-formatting dependency adapter. Sole target: Linux
x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base/reference revision: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
Independently authored Rust and evidence are MIT. No gate or identity credit.

## New bounded recovery

The complete FDE `0x5c45ca0..0x5c45d1b` (123 bytes) is the reserve adapter
called by the decimal join helper at `0x5c46135`. Its concrete caller supplies
buffer metadata at stack +0x20, length zero, and additional capacity from
`rbx`. This packet recovers the adapter's arithmetic, helper ABI and ownership
transition, rather than repeating the previous join-table recovery.

Overlap inspection included the assets formatter-handoff packet, catalogue
and seed records, byte-window registry, and the sysroot-residual-census packet.
The latter explicitly describes this 123-byte specialized
`do_reserve_and_handle` clone as unreproduced. That name is inferred dependency
attribution, not a symbol recovered from this stripped function. Previous work
`744823ed781073d7b6186400181f7db30899de82` remains intact in Git; its decimal-join
packet is absent from this coordinator-provided snapshot. Its recorded base is
identical to this base, so there is no intervening base drift to repair. No
fetch, lock manipulation, existing packet edit or registry change was made.

## Binary observations and inference

All addresses are ELF virtual addresses; the replay converts them through ELF
sections and validates actual FDE bounds. `observations.json` retains every
instruction in both complete functions being compared, their hashes, original
call-site bytes, relocation records, tool versions and exact comparison result.
The analysis is complete for the selected 123-byte adapter, not its callees.

* `+7..+10` adds length and additional capacity, branching on unsigned carry.
  Overflow goes directly to the shared error slot with first argument zero;
  the second register is not established as an error payload on that path.
* `+15..+65` reads old capacity at metadata +0 and pointer at +8. The new
  capacity is `max(wrapping_double(old), checked_length_plus_additional, 8)`.
  The unsigned comparisons distinguish 8 from 9 and old capacity 4 from 5.
  Valid allocated byte-buffer capacity is at most `isize::MAX`; wrapping
  double is recorded as instruction semantics, not permission for invalid
  allocation metadata.
* At `0x5c45ce4`, a direct call to `0x5c45bd0` supplies an output pointer,
  old capacity, old pointer, new capacity, alignment 1 and element size 1.
  The helper's exact FDE is `0x5c45bd0..0x5c45c9e`; its body digest is retained.
  Inspection shows it checks allocation size and the signed allocation bound,
  and writes success/error payloads. Its allocator calls are not reconstructed.
* The adapter tests the returned low dword for tag 1. For the valid tag-0
  success case it stores result +8 into metadata +8, then new capacity into
  metadata +0. It does not update a length word or free anything itself.
  For tag 1 it passes result +8 and +16 to the error handler without changing
  metadata. Both error sites resolve through slot `0x64df498`; its actual
  RELATIVE addend is retained. Error-handler behavior is outside scope.

`reserve.rs` implements the entire adapter with explicit external helper
boundaries. Its Rust `Result`/error enums express the observed valid tags and
the zero niche for capacity overflow. These are inferred types, not recovered
source. A corrupt helper result with a non-0/1 tag is outside the Rust enum
contract; no equivalence is claimed for such an invalid value.

## Comparison, controls and replay

From repository root, with Python capstone/pyelftools and rustc 1.95.0:

```sh
python3 research/work-items/RE-004-i3908-assets-ownership-byte-reserve/replay.py
```

The same no-argument command works from the packet directory as `python3
replay.py`. Only authored Rust is executed. The captured ELF is read statically;
no target execution, emulation, network, Cargo download or service is used.
Builds are sequential, using `--edition=2021 --crate-type=lib -C opt-level=3
--emit=obj`; the test executable uses edition 2021 and opt-level 3. Temporary
builds live under ignored `work/`. Two complete object builds are identical.
No assembly, target bytes or patched machine code enter the Rust candidate.

The full comparison is **extent-mismatch: target 123 bytes, candidate 119**.
No masks, padding, truncation or normalized identity are used. The raw
same-offset equal count in the JSON is diagnostic only, not coverage. The
candidate uses a GOT call for the grow helper instead of the target's direct
call, loads the common result payload earlier, and tests the valid enum's low
bit rather than comparing its dword to 1. These differences are preserved.

The 110 fixtures cover zero, 7/8/9, doubling, required-capacity dominance,
large capacities, `usize::MAX` addition without overflow, and carry boundaries.
Each is checked against both successful and failed mock allocation (220
outcomes). Mocks verify every helper argument and both metadata fields, including
unchanged metadata on all failures. They do not allocate or dereference the
synthetic pointer values. The fixtures evaluate arithmetic established by the
static instruction contracts; they are not captured runtime oracles.

The replay rejects mutations at all 23 recorded instruction-contract starts.
Three independently compiled Rust corruptions (minimum 7, unchecked addition,
and storing required length as capacity) fail the same fixtures. Static direct
branch destinations must be instruction boundaries inside the exact FDE.
These controls validate the bounded checks, not arbitrary corruption handling.

## Checks and remaining gaps

`make doctor verify` passed, including authenticated target/import checks and
9,654 existing packet manifests. Verbose output is in ignored
`work/worker25-doctor-verify.log`. Focused replay passed from root and packet
directory; manifest validation and `git diff --check` passed. `make reproduce`
results are recorded in `validation.txt`. Full suite/catalogue are assigned to
the coordinator and are not claimed here.

This closes a missing Rust adapter/dataflow recovery, not its build identity.
The grow/error/allocator implementations, unwind behavior, original enum source
identity and exact compiler/codegen context remain unresolved. No masked field
in the earlier join comparison is removed by this unequal-extent candidate.
Next: recover and compare the complete `0x5c45bd0` allocation helper, including
its size-error return layout and allocator ownership, before integrating this
adapter into a byte-identical dependency closure.
