# RE-001 #3929 Exchange perp_to_annotation map writer

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. Does the unattributed FDE at 0x2d57020 encode
a map, and what distinguishes it from 0x2d57470?

## Observations and ownership

The Exchange serializer 0x2c6bee0 calls 0x226dea0 at 0x2c6bfcc.
That newtype wrapper calls 0x2895bb0 at 0x226e0fb. At 0x2895d7f the
parent loads the 18-byte key perp_to_annotation from 0x5ff644. The
named path calls write_str at 0x2895d8e. Both paths reach the add of
0x1e0 to R15, then pass the resulting pointer in RSI to 0x2d57020
at 0x2895da9. Caller and helper anchors are in
RE-009-i3923-abci-relocations-wave2-115, RE-001-node115-foundation-fde-twins
and RE-002-node115-rmp-encode-link.

The complete FDE [0x2d57020, 0x2d570fb) tests the high-bit-only sentinel
and constructs a tree iterator or two deque slices. Its three multiplies
at 0x2d57093, 0x2d5709a and 0x2d570a1 use 120. At 0x2d570ed it calls
0x220c680, which calls the tuple writer 0x228dee0 at 0x220c7fb.
See RE-005-node115-wave20-rmp-serde-a-census and RE-002-node115-deps-wave-serde.
Attribute the map's own Serialize method to foundation following the
base type ownership in RE-010-i3912-direct-action-serializers.

## Comparison and controls

The independent MIT probe reuses the sibling spot-fields map and locked
dependencies. It selects an owned Vec sink and opaque pair with a
120-byte stride. No semantic meaning is assigned to the placeholder
u64 words. Two fresh builds agree on the object body, relocation,
STT_FUNC and unwind comparison. See comparison.json and offline.log.

215 of 219 bytes match raw. All 215 outside the single PLT32 at +206
match. Using the observed collect_seq address with S+A-P and addend
-4 gives a unique full target match. This is a placement check using
an observed callee. Each stable low-bit mutation fails. Mutations
inside the operand fail address binding. A one-byte frame truncation
and the 56-byte-row sibling 0x2d57470 are rejected. Ring and tree
tests run only on the probe.

## Reproduce

From repository root on Linux x86-64 with Rust 1.95.0, Python 3,
pyelftools and Capstone. The build uses locked offline ThinLTO,
overflow checks and three probe codegen units.

    set -eo pipefail
    p=research/work-items/RE-001-node115-residual-annotation-map
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" work/annotation-left
    bash "$p/build.sh" work/annotation-right
    python3 "$p/check.py" work/annotation-left work/annotation-right | diff -u "$p/offline.log" -
    python3 tools/byte_window_overlaps.py
    make verify catalogue-check

Append --register to check.py for initial registration and run make catalogue.

## Gaps

The local sequence helper measures 1283 versus 831 bytes. No parent,
helper, data, vtable or global unwind credit. Exact row types, nested
field semantics and the original source syntax are unknown. Next trace
the element serializers reached from 0x228dee0 to refine the value type.
