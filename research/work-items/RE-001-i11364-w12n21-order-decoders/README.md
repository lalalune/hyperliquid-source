# RE-001 / #11364 / #3929: orderbook family-A decoder unwind bindings

Component: orderbook. Target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
New work is confined to this packet. MIT applies to the replay; reused source
and vendored dependencies retain their existing licenses.

## Question and selection

Can the largest orderbook family absent from the bulk unwind ledger be rebuilt
and bound to complete target function/unwind records? The supplied coordinator
snapshot is recorded in `selection.json`. The family-A decoder packet has 130
orderbook windows absent from the bulk ledger, more than the next candidates
(orderbook relocations wave1: 51, alternate serde visitors: 43, serde types: 34).
We compile the existing `state` variant, which supplies the largest usable
subset. Its source is independently authored repository Rust, with licensed
vendored serde/MessagePack/JSON dependencies. No inferred proprietary source,
byte transplantation, or captured-target execution is used.

`focused-records.json` preserves only those 130 source census records, including
full target-body hashes, bounds, source symbols and relocation records. The
previous worker-21 packet's address list is preserved in `selection.json`:
there is no overlap. Historical Git objects were used only to check duplication;
replay requires none. Neither the mutable registry nor a generated catalogue
is pinned as a whole. `inputs.json` hashes the required state harness, local
vendor source packages, Cargo metadata and the three static comparison tools.
The source packages include their licenses and build-script inputs; unused
Cargo patch packages retain only metadata, target discovery files and licenses. No source
or dependency file outside this new packet was edited.

## Observations

The state build binds 103 complete target functions, each with an exact unwind
comparison, including 84 LSDAs. Code equality is relocation-normalized for all 103 (zero raw-equal complete
bodies); the smallest binding retains 627 unmasked identifying bytes.
The other 27 focused records remain unbound by
this build; they are retained as negative results, not credited. By source
record: BookOrder 14, TriggerOrder 14, WaitingTwap 14, TrailingStopOrder 14,
TwapSchedule 13, OrderCore 12, Slab 10, TwapState 6, PerpData 6.

All addresses are ELF virtual addresses. Target FDE ends must equal the pinned
record ends, and the complete target body must have the recorded SHA-256.
Compiled STT_FUNC sizes must equal those complete extents. The compiler symbol
must name the expected record (or the documented BookOrders wrapper for Slab).
Code must match outside the compiled object's actual relocation fields. No
synthetic masks or patched instructions are accepted. The output records list
every masked field and count the remaining identifying bytes.

`measurements.json` preserves compiled and target CFA programs, normalized CIE
bytes, personality identity, LSDA bytes, decoded call sites and type entries.
This uses the shared `tools/unwind_compare_115.py` rules: link-time pointers are
resolved by identity; record contents are compared, and end-of-object padding
would be classified separately. These bindings need no padding exception.
The source allocator is an external jemalloc ABI. Cargo reaches final linking
and exits 101 with exactly six unresolved `_rjem_*` names. Replay retains the
failure and requires that known diagnostic set before inspecting generated
post-ThinLTO objects. This is an object reconstruction, not a linked executable.

For a focused raw instruction view, `slab-disassembly.txt` contains
`objdump -d --start-address=0x18270a0 --stop-address=0x182735b` of the target (trailing whitespace removed).
Its complete Slab decoder boundary also appears in the focused records and
measurements. Source type ownership is supported by the existing census and
the compiled symbol plus full-function match; it does not recover all original
source names or prove helper identities.

## Replay and controls

From the repository root:

```sh
python3 research/work-items/RE-001-i11364-w12n21-order-decoders/replay.py
python3 -m unittest tests/test_fam_a_order_decoders_115.py -v
make doctor verify
make reproduce
make catalogue-check
```

Replay has no required arguments. It checks source/tool hashes, then copies
only this packet, pinned source/tool inputs and the static target into two
isolated absolute repository layouts below ignored `work/`. It invokes the
same replay in each layout and requires identical comparison reports after demangling symbol names and
removing only diagnostic crate disambiguators (`crate[hex]::`). The raw symbols
from both paths are preserved in `symbols.json`. No code, relocation or unwind
field is changed by this diagnostic normalization.
It never runs the target or the generated harness. Cargo is locked and offline.
An existing replay build directory may be reused by Cargo; deleting one's own
ignored packet work directory is optional when a completely fresh rebuild is
wanted.

Compiler: rustc 1.95.0 (`59807616e1fa2540724bfbac14d7976d7e4a3860`),
LLVM 22.1.2; cargo 1.95.0 (`f2d3ce0bd`). Linux x86-64; Python 3.12.3;
GNU objdump/c++filt 2.42. The existing release profile uses opt-level 3, overflow checks
and ThinLTO. Replay adds `-C save-temps -C symbol-mangling-version=v0`, target
`x86_64-unknown-linux-gnu`, and one Cargo job. Exact commands are in replay.

Every successful candidate is also tested with a changed unmasked code byte,
a truncated body, and a one-byte-shifted target boundary. Each of the six unwind
comparison fields is independently corrupted and must produce a difference.
A two-byte truncated LSDA must be rejected for every candidate with an LSDA.
Duplicate compiled candidates are tested too; control totals therefore exceed
the number of unique bound target addresses. The focused existing decoder
suite adds its three offline tests; these are not captured runtime fixtures.

## Limits and next question

This is new compiled-object/unwind evidence for existing reconstructed Rust,
not new semantic source recovery. Relocated call/data destinations, helpers,
vtables, whole-ELF layout and original source ownership beyond the compared
record remain outside this binding. Relocation equality alone cannot distinguish
byte-identical twins. No node behavior, network compatibility, whole-component
completion, coverage percentage or numerical milestone credit is claimed.
No progress gate or shared registry is changed.

The normal state variant leaves 27 selected windows unresolved: TwapWireSerde
5, OrderWireSerde 5, ModifyWire 4; two each of TwapSchedule, Slab, BookOrder,
WaitingTwap, TrailingStopOrder and TriggerOrder; and PerpData 1. Next work can
try the existing second JSON-band and wires variants, retaining their exact
source provenance, to resolve those particular missing object bindings.
Full repository tests are not claimed; the focused suite is the validation for
this evidence-only addition. `make catalogue-check` reports a stale existing
`research/catalogue/byte-coverage.json`; that shared generated file is unchanged.
See `validation.log` for actual results, including the retained link limitation.
