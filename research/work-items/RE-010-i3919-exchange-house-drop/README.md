# RE-010 #3919 | Which destructor runs on the Locus clearinghouse rows?

Exchange dependency, owned by risk. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new first-party window at 0x230f810..0x230fc59. Static analysis only.

## Observations

The [Locus byte reader](../RE-010-i3919-exchange-locus-bin-cleanup/README.md)
at 0x183c570..0x183c857 calls 0x230f810 at 0x183c7bb and 0x183c828.
Its vector cleanup 0x18a5920..0x18a59e2 calls the same address at
0x18a5950 and 0x18a59b0. All four loops advance by 0x510 bytes.
These transfers identify the element of the Clearinghouses vector.
The [Clearinghouse visitors](../RE-001-node115-clearinghouse-visitors/README.md)
at 0x2680850..0x2680aed and 0x26866a0..0x26869cd use the same
stride and destructor at 0x2680a20, 0x2680a9f, 0x2686904 and 0x268698f.
0x268090e calls the element decoder at 0x1beb080. Both visitors belong
to risk, as does the struct expectation at 0x2773db0. This assigns the
element drop to risk while closing an outgoing call from exchange.
The earlier Locus probe represented this element with a 221-byte drop.
The new 1,097-byte comparison covers that missing callee separately.

| Row offset | Instruction or call | Observation |
| --- | --- | --- |
| 0 | 0x230f840 | Free nested storage at stride 32 before freeing the outer vector |
| 0x30 | 0x230f877 | Capacity niche selects tree at +0x38 or deque at +0x30 |
| 0x30 | 0x230f881, 0x230f88f | Calls 0x2471e20 or 0x24fb0a0, then reloads deque capacity for 72-byte rows |
| 0x18 | 0x230f8b0 | Free the byte buffer |
| 0x60, 0x148 | 0x230f8c9, 0x230f8d5 | Call 0x230e0c0 and 0x230d930 |
| 0x2f8 | 0x230f8e4 | Free at stride 24 or call 0x2470e10 |
| 0x4c8 | 0x230f986 | Iterate through 0x2444c50 |
| 0x318, 0x338, 0x358 | 0x230fa26, 0x230fac6, 0x230fb66 | Three 16-byte row stores share 0x24465c0 |
| 0x378 | 0x230fb8a | Call 0x2308660 |

The 0x2471e20 tree and 0x24fb0a0 deque both reach 0x247d140. The
deque cleanup also reaches 0x24aba90 twice and via 0x24b2130.
The tree guard at 0x2434f20 calls the same 0x244d810 iterator as
the tree. Landing pads in the parent reach 0x22fcce0, 0x2476150 and
0x23122b0. All eight matching helpers were already registered and
receive no new credit. The earlier [deque](../RE-002-node115-alloc-p03-unit-splits/README.md)
and [tree](../RE-001-node115-p06-l1map-readers/README.md) comparisons
used separate probes. The new comparison follows both in one build.

## Inferences and controls

The replay independently binds names and offsets through the
[serializer checks](../RE-008-clearinghouse-fields-115/README.md).
The calls and releases follow field indices 0, 1, 2, 8, 9, 10, 15, 16
and 17 of 0x4482170, including halted_assets before the lower-addressed
override map. The last call uses the offset of moh. Within field 0,
0x3c40400 names universe, marginTableIdToMarginTable and
collateralTokenName at 0, 0x30 and 0x18 respectively.

Rust field names describe a possible layout. The inferred Margin row
uses a string and a nested map. The parent shape and destruction order
come from the sites above. Users, Oracle and Mode stand in for opaque
subobjects. Their internal fields and scalar padding carry no semantic
claim. The keep functions give shared tree drops and iterators other
users. The allocator adapter comes from the MIT
[exchange drop probe](../RE-010-i3919-exchange-begin-block-drops-wave4/probe/base/src/lib.rs).

Two independent builds agree. The 1,097-byte function matches 992
bytes raw and all 977 outside 30 four-byte RELA fields. Among the
13 FDEs of that length, the nearest other candidate differs at 919
unmasked bytes. All nine functions match after placement at the
observed addresses, including 65 PC-relative transfers and GOT
references in total. Every slot has addend -4 and a zero placeholder.
The comparison checks repeated symbol identities, local definitions,
cross-object references, the deallocator and panic GOT entries, CIE,
CFA and LSDA including 81 bytes of exception data for the parent.
Each shifted destination, shifted start and individual byte mutation
fails the placed comparison. See [offline.log](offline.log) for the
extents and [census.json](census.json) for symbol bindings, raw hashes,
unwind records and all residual difference offsets.

With five codegen units the ThinLTO import limit 65 retains the deque
capacity reload. Limit 100 produces 1,078 bytes and limit 25 gives
653. A second layout changes the 24-byte store key from u32 to u64,
the tree key from u64 to u32 and the small stores from deques to vectors
with an extra word. It reproduces all nine unlinked bodies. Its
0x2470e10 callee differs at 92 fixed bytes versus 14 for the first
layout. The parent does not uniquely identify these types.

## Open boundaries

0x230e0c0, 0x230d930 and 0x2308660 remain 196/520, 244/1208 and
244/1148 bytes in this build. Iterators 0x2444c50 and 0x244d810 also
differ in length. The equal-length 0x24465c0, 0x2470e10 and 0x247d140
differ at 766, 14 and 14 fixed bytes. No allocator implementation,
vtable identity, original link layout or full exchange identity follows
from these observed destinations. The sibling element drop at 0x5b23800
is outside this comparison.

## Replay

Run from the repository root with rustc 1.95.0 (59807616e, LLVM
22.1.2), Python 3, pyelftools 0.33 and Capstone 5.0.7. Each build
keeps the post-ThinLTO STT_FUNC objects and skips linking.

```sh
set -eu
p=research/work-items/RE-010-i3919-exchange-house-drop
d=$(mktemp -d work/house-drop.XXXXXX)
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do bash "$p/build.sh" "$d/$n"; done
python3 -B "$p/compare.py" "$d/a" "$d/b" >"$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
```

The initial capture adds --write to the comparison. Registration adds
--register and uses RE-008-alt-state-decoders/census.py. Only the parent
enters fp-risk.json. Neither the probe nor the target is executed.
