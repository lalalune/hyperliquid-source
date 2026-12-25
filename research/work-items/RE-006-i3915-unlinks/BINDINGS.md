# RE-006 #3915 · Additional cancellation helper checks

Run `python3 -B research/work-items/RE-006-i3915-unlinks/bindings.py`
from the repository root. It verifies [bindings.json](bindings.json),
[helper-unplaced.bin](helper-unplaced.bin) and [helper-placed.bin](helper-placed.bin)
against Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[bindings.log](bindings.log) records a clean rebuild. The original four-body
comparison and window candidates are unchanged. This supplement requests
no new registrations.

The experiment builds a temporary copy using the same locked compiler
and inline hints as [compare.py](compare.py). It appends the MIT allocator
adapter from [RE-002](../RE-002-node115-alloc-ring-row-units/probe.rs),
which is inactive in tests. It also uses
[an error layout projection](helper/clearinghouses.rs) for the immutable
group lookup and calls its mutable counterpart before a perpetual resting
release. The vtable size and alignment are 112 and 16. Only tag 342 is
constructed. Inactive drop-bearing payloads are based on
[RE-005](../RE-005-node115-error-drop-glue/candidate/src/tags.rs).
The full error formatter and error destructor remain external. The adapted
Rust tests recognize the specific unwrap payload in place of the former
group marker. An early adapter split the message at the first colon in
`Result::unwrap()` and rejected the first missing group. Checking the whole
message fixed this harness error. All 269 paired cases and 44 direct
group lookups pass at optimization levels 0 and 3.

| Native FDE | Bytes | RELA | Rust evidence |
|---|---:|---:|---|
| `0x243a3b0` | 62 | 2 | Order core destruction |
| `0x2437740` | 297 | 11 | Display row destruction, calls the local copy |
| `0x230af10` | 297 | 11 | Local copy recursing on itself |
| `0x2a8b370` | 139 | 8 | Mutable group lookup |
| `0x26f5d10` | 768 | 18 | Ordered slot map swap removal |
| `0x24c8ac0` | 357 | 0 | Signed price ring binary search |

All 1,920 placed bytes compare equal. Only the listed object relocation
fields are written. Each destination perturbed by one byte fails the
unmasked comparison. Binding the outer row destructor to itself or using
the neighboring immutable lookup's panic coordinate also fails. Both
native callers' sites are recorded separately from Rust symbol references.
In particular the emitted core drop and alloc search are complete matching
helpers, while Rust directly references a different ring wrapper and
inlines some cleanup. Rust calls the outer row drop four times per
finalizer, #115 twice per finalizer. The alternate finalizers remain at
8,495 and 8,351 bytes against 8,730 and 8,586 native bytes. Their raw objects
follow the six helpers in the unplaced binary. Neither finalizer matches.

Placement uses the previously verified
[IndexMap transfer](../RE-002-node115-indexmap-raw-groups-link/linked-comparison.json)
for swap removal, independently checking every saved GOT name and target,
the compiled location suffixes and coordinates, and the message bytes.
The other external calls and immutable data are read outside the six FDEs
in the perpetual finalizer. The child copy address and mutable panic
coordinate are native observations. The child calls itself twice. The
mutable coordinate immediately follows the immutable one. Its native
line and column differ from this projection's, and its vtable refers to
the original formatter and destructor. These are placements against the
known image. They do not reconstruct an independent executable or prove
uniqueness of the dependency version.

The offline interpreter runs 44 group probes at lengths zero through
three, including 9,999 and 10,000 as well as the maximum unsigned asset.
Seventeen calls return the corresponding 0x510-byte row and drop the
unused error. On 27 misses, the actual tag, message, vtable and location
arguments are checked, then a synthetic exception follows the actual
LSDA pad through tag destruction to resume. Rust compares the selected
row or the precise panic string. The target formatter is outside the
replay. Twenty direct core and row cleanup probes release 56 buffers,
checking pointer, allocation size, flags, release order and the remaining
allocation map. These include empty and spare allocations, nested rows,
zero capacity and the absent-builder niche. The checks use staged
allocations and synthetic exception delivery, with no captured process
execution or claim about OS unwinding.

A second host with `rust-src` installed produced identical body bytes and
different LLVM symbol suffixes. The probe now maps the installed sysroot source
tree to the compiler commit path used by rustc without that component. The
unmodified report, symbol names and both byte streams reproduce on that host.
