# RE-009 / #3910: internal index-key shortening in Rust

Component: storage, embedded RocksDB dependency (not first-party ownership).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `d5b5674f36e497e62eba497860bcba06577a1536`, supplied coordinator/w14.
Independent MIT Rust: `candidate.rs`, with no external crate dependencies.
No existing source, registries, prior packets or gates are changed.

## Gap and scope

The prior key-separators packet recovers user-key transformations and explicitly
leaves the internal-key adapter open. Current storage Rust has no such adapter.
The native dependency registry already has a GCC source-linked match for both
functions. This packet does **not** claim new native coverage or repeat that
match: it supplies two previously absent Rust adapter recoveries, tested
callback contracts and an actual compiler-produced full-symbol comparison.
The earlier reset-cycle work is not repeated or restored.

Overlap review covered storage implementation paths in research/components.json,
existing RE-009 rebuilding packets, README address/name searches, and the native
library records. `focused-records.json` retains only the exact two selected
records and digest-bound empty seed status; replay checks their body digests
against the target. It does not pin a changing registry or rely on old Git
objects. No registered existing source is edited, so prior manifest dependencies
remain unchanged. `dependencies.json` pins just the two existing FDE parsers used.

## Original static observations

All addresses are original ELF VAs, not rebased analysis coordinates. Complete
indexed FDE bounds, compact original bytes/disassembly, decoded CFG transfers,
RIP-relative data references and dynamic relocation absence are retained in
`observations.json` and `target.asm`:

| Body | FDE range | Bytes |
| --- | --- | ---: |
| Internal separator | 0x6144fd0..0x6145200 | 560 |
| Internal successor | 0x6145230..0x6145440 | 528 |
| Separator exception cleanup | 0x6144fa6..0x6144fcb | 37 |
| Successor exception cleanup | 0x6145200..0x6145225 | 37 |

Replay authenticates the whole artifact and the FDE/index association, then
requires complete decoding and internal branch destinations on instruction
boundaries. These are four extents (1,162 bytes), not four recovered Rust
functions. Cold cleanup is retained as an explicit unimplemented exception gap.

The ordinary bodies subtract eight from key lengths (0x6145008/501d and
0x6145268), copy only the user part, and invoke comparator slots +0xa0 (separator)
and +0xa8 (successor). The separator's limit slice also excludes its trailer.
The length predicates at 0x614508a/508f and 0x61452d0/52d5 skip comparison only
when the candidate is **longer**. Equal-length replacement is permitted.
The secondary comparator at object +0x20, vtable +0x10 compares original user
key with proposed user key. The signed-negative branches at 0x61450b6 and
0x61452fc accept any negative result, not only -1. There is no extra limit
comparison or trailer comparison in these bodies.

Acceptance loads the type byte at 0x9702ab, ORs it with
0xffffffffffffff00, appends eight little-endian bytes, then swaps the temporary
string into the original. Static reading establishes that byte is **0x16**;
the trailer is `16 ff ff ff ff ff ff ff`. The original trailer is not retained.
An initial working assumption of 0x17 was corrected from this byte before tests;
0x17 is now a rejected compiled mutant. Rejection destroys only the temporary,
leaving the original key untouched. The inferred name is the registry's
ShortenedIndexBuilder helper; the instruction observations are independent.

Six direct E8 xrefs are validated on instruction boundaries in three complete
caller FDEs: 0x6145720/5745, 0x6145a80/5aa5 and 0x6146480/6d8b. Their enclosing
bounds/hashes are retained. This connects the adapters to index-builder code;
it is not a complete indirect-call census. Every direct external transfer is
recorded, including cold cleanup. PLT/GOT relocation resolution identifies
string allocation/append/swap/dispose, sized delete, memcpy, length/logic errors,
stack check and unwind resume. Comparator calls remain runtime-selected.

## Rust recovery and comparison

The two functions preserve the complete ordinary allocation-success adapter
contract through an authored Comparator trait. Callbacks receive only user
keys; length rejection short-circuits the compare callback; acceptance writes
the sentinel and replaces the original. Generic callbacks permit testing
reverse/custom orders without assuming bytewise order. Callers remain
responsible for sensible comparator results; the adapter deliberately does not
add a limit check that the native body lacks.

Inputs shorter than eight bytes return ShortInternalKey without callbacks or
mutation. This is an **authored safety guard**, not recovered target behavior:
the native lengths subtract eight without a corresponding guard. Return bool,
trait/Vec layout and ownership are also authored API decisions. No timestamp
stripping beyond the eight-byte internal trailer is invented.

Two independent rustc compilations produce identical objects. Complete Rust
symbols are 397 and 361 bytes versus target hot FDEs of 560 and 528 bytes.
Both comparisons are **extent mismatches**. No padding, truncation, assembly
substitution, normalization or raw-equality credit is used. `candidate.asm` and
observations retain full Rust bytes and each relocation, including section
identity/hash for local growth-helper references. Rust allocation, memcpy,
deallocation and capacity-error dependencies differ from C++ string helpers;
indirect trait dispatch differs from the native vtables. Helper, vtable,
allocator, exception and ABI equivalence are not established. Cold target
cleanup is not silently folded into a matching denominator.

## Replay and checks

At repository root, no arguments or networking:

```sh
python3 research/work-items/RE-009-i3910-storage-rebuild-internal-shortening/replay.py
```

Requirements: Linux x86-64, rustc 1.95.0 (59807616e), Python 3, Capstone 5.0.7,
pyelftools 0.33, retained #115 artifact, and the two pinned tools. Inspection
also used GNU objdump 2.42. Compilation flags are retained exactly in
observations; compilation runs from the packet using relative candidate.rs,
with opt-level=3 and panic=abort. Tests use debug and opt-level=3, both with
overflow checks. Only newly source-built test executables run. No captured
instructions are executed or emulated. Output goes under ignored work/.

Three tests pass in each profile. The callback matrix has 6,048 cases across
zero/equal/shorter/longer lengths through 4,096, seven comparison results
including i32::MIN/MAX, both operations and three original trailers. It checks
exact callback arguments/order, compare short-circuit, unchanged rejection,
equal-length acceptance and trailer replacement. Every input length 0..7 is
rejected atomically. Composed bytewise controls include equal/prefix limits,
ff exhaustion, embedded zeros, suffix carry, strict limit exclusion and
successors with every change position at selected boundary lengths. The
separator test oracle enumerates qualifying prefixes rather than copying the
native bytewise branch structure. Seven compiled mutants are rejected:
strict length, growth acceptance, equal/reversed comparator result, wrong type
byte, limit-trailer leakage and original-trailer leakage.

Baseline make doctor and make verify passed; verbose logs are under work/.
Final validation, isolated-path replays, manifest checks and diff check are
recorded in validation.txt. Full-suite/catalogue checks remain coordinator-owned.
No inventory or literal-analysis inputs changed or were interpreted; focused
instruction/data inspection does not require make reproduce.

## Remaining gaps

No acceptance gate is requested. This is bounded Rust recovery, not complete
database lookup, full SST writer integration, a whole-module denominator or
node identity. Native exceptions and invalid short-key behavior, C++ string
allocation/layout, complete comparator/vtable identity and callers' comparator
selection remain open. Next: validate the index-builder branch that chooses
separator versus last-key successor and connect these Rust APIs to that caller.
