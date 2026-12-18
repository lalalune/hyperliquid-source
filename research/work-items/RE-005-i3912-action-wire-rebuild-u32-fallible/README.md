# RE-005 #3912: standalone fallible fixed-u32 encoder recovery

Component: action-wire; shared rmp helper retains foundation attribution.
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2` (coordinator snapshot).
Independent MIT Rust candidate; encoding only, no captured execution or emulation.

## Increment and overlap

This packet adds a standalone safe Rust recovery of the **complete valid-buffer
behavior** of fixed-u32 writer `0x3d51f40..0x3d520cb`, with its word-sized return
status, forced-width encoding, growth refusal and committed-prefix semantics.
The earlier minimal-width parent recovery did not directly expose this helper:
values below 65536 take other parent paths. Tests here directly cover those
values as four-byte payloads and enumerate every halfword in each payload half.

The older dependency rebuild already matches this 395-byte window. Its exact
focused record and the seed record are preserved in focused-records.json; no
new coverage bytes or new discovery of its established semantics are claimed.
The u16 work named in the assignment is excluded even though absent from this
snapshot. The cancel-owned-helper packet already closed 0x46ac020 and is also
excluded. Searches found no standalone fallible-u32 Rust recovery in this
snapshot. Existing u64_growth.rs supplies the licensed buffer/growth structure;
its checker supplies the static-check scaffold. Both are read-only references,
not replay dependencies. No existing registered source is modified, avoiding
all existing packet pins. Candidate, probe and replay live entirely here.

## Observations and inference

Coordinates are ELF virtual addresses mapped through executable sections.
The actual .eh_frame FDE is [0x3d51f40,0x3d520cb), 395 bytes. All 108 instructions
decode; a local CFG traversal reaches every instruction and a return, with no
branch or fallthrough outside instruction boundaries. Calls are treated as
returning for reachability; this is not a path-feasibility proof.

The Vec state uses capacity/pointer/length at 0/8/16. The marker store at
0x3d51f67 commits ce, and 0x3d51f76 advances length before payload reservation.
The payload is bswap esi then a dword store at 0x3d51fff, advancing length by 4.
Return RAX receives 0 on marker refusal, 1 on payload refusal and 2 on success.
Growth chooses max(8, twice old capacity, required). The checked finish_grow
layout boundary is pinned at 0x43bd56d; invalid layouts are modeled as refusal.

Calls at 0x3d51fcc and 0x3d5204b target finish_grow 0x43bd550; defensive reserve
calls at 0x3d52091 and 0x3d520ba target 0x43bd910. Checked xrefs at 0x46abfa4
and 0x46abfde connect the TWAP cancel FDE 0x46abec0..0x46ac018 to unsigned parent
0x3d517e0..0x3d51a52. Its call at 0x3d51869 reaches this fixed-u32 helper.
This is a focused call chain, not a global xref census or unique ownership claim.
Compact original instruction bytes and xrefs are in observations.txt.

Interpretation: a rejected payload allocation retains the marker and prefix;
a retry appends a second marker rather than rolling back. Rust's growth policy
callback models success/refusal, while host storage stays safe and separate
from logical capacity. It must not mutate/reenter the buffer. Small permitted
host allocations must succeed. Native pointer ABI and allocator internals are
not reconstructed by this representation.

## Reproduce

From repository root, no arguments required:

```sh
p=research/work-items/RE-005-i3912-action-wire-rebuild-u32-fallible
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

Python 3.12.3, capstone 5.0.7, pyelftools and rustc 1.95.0
(59807616e) are used. Builds are sequential, edition 2024, opt-level 0 and 3,
overflow checks enabled. Only independent Rust executables are run; target
bytes are parsed statically. Builds go under ignored work/. No Cargo or mutable
registry dependency is required. inputs.json pins the exact source, probe,
focused records and two repository ELF parsers; the full target digest is
checked before inspection. --write updates this packet's derived output only.

Each build compares **204,530** cases to an independent Python specification
of checked target stores: capacity 0..20, every valid length, three refusal
schedules, width boundaries and bit neighbors, plus all 65,536 high halfwords
and all 65,536 low halfwords with a nonzero companion. Prefix, emitted bytes,
logical capacity, ordered growth requests and return tag are compared.
Counts: 2,226 marker failures, 7,950 payload failures, 194,354 successes.
Two Rust unit tests check layout limits without giant allocations and a
payload-failure/retry sequence. Debug and optimized outputs must be identical.

Controls reject five compiled Rust mutants (marker, endian, minimum growth,
payload failure tag and required width), 21 target anchor mutations, a truncated
body and a branch into an instruction interior. An initial CFG control changed
JE to JNE, which preserves structural reachability and correctly survived;
the final CFG control changes the branch destination instead. This failed
control design is not represented as a semantic CFG proof.

## Actual compiler comparison and limitations

results.json and compiler-body.bin retain the fresh unmodified optimized
monomorphization, its exact extent/hash and all real ELF RELA records. This
candidate is **208 bytes versus 395 target bytes: unequal extent and failed raw identity**. No normalization masks,
relocation placement or transplanted target bytes are used. Two direct PLT32
calls refer to the safe Rust grow function; a GOTPCREL refers to grow_one;
another PLT32 refers to reserve. Those are not justified identities for native
finish_grow/reserve and remain unbound. A smaller wrapper does not mean the
complete implementation is smaller: its helper code is outside this extent.

The checked helper has already matched published rmp code in an older packet;
this independent safe candidate adds a callable tested model, not a replacement
identity claim. The full u32 Cartesian domain is not exhausted. Captured
runtime equivalence, corrupt Vec states, allocation exceptions/panics,
defensive reserve paths, pointer/allocator ABI, unwind metadata, recursive
helper closure and whole-component identity remain open. No gates requested.
Next: compare a native-layout implementation plus its separately built grow
helper with independently established call bindings.

## Verification

Exact commands and outcomes are in validation.txt; replay.log retains the raw
final replay output. Two isolated root paths contain only this packet, its
pinned parser inputs and the authenticated target and reproduce all outputs.
make doctor verify passed before changes. Final make verify and diff checks
are recorded separately. No inventory/literal interpretation changed, so
make reproduce is not required. Full suite/catalogue checks remain with the
coordinator; no such result is claimed here.
