# RE-010 #3920 · MainOrHip3 JSON calls in one ThinLTO link

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 4d57c94fed over 435cc5d468. Static linked ELF virtual addresses.
Can one build preserve the [reader candidate](../RE-010-dex-hip3-dispatch/)
while resolving the 207/102 and 1069/619 helper gaps from
[bindings](../RE-010-dex-hip3-bindings/)?

## Evidence

The parent at [0x1e14ba0,0x1e16bf9) still fails with 7,060/8,281 raw
and 576 fixed differences. Its compiler body SHA-256 is unchanged.
Of 175 compiler fields we revisit the 15 calls to 0x1d75420 and the
GOT reference at +423 through 0x64e08f8 to 0x5c56b60. Reuse the prior
instruction pairing only after checking both body hashes. Four fields
at +6991, +7021, +7057 and +7090 occur 21 bytes later in the node.
All 15 linked probe calls select the same peek_error even though a
second 102-byte copy exists. Its +39 calls position_of_index at
0x5c56920. The tail via 0x64e0b08 selects Error::syntax at 0x5c54800.

At 0x5c56ba2 the string path sets esi to one. A second consumer at
0x5c56f10 clears esi at +65. Both reach 0x5c55f50. Its unsigned
byte-minus-34 test accepts table indices 0..83. The 84 signed entries
at 0x946230 give nine distinct escape arms and 75 default entries.
The 'u' arm reaches 0x5c56110 and its +801 displacement returns to
0x5c55f50. The two hex decodes at +33/+282 reach 0x5c571d0. Its
two GOT slots select 512-byte tables at 0x9466d0 and 0x9464d0.
All 256 signed entries in each match the probe and the digit rules
(invalid -1, valid nibble shifted by four or zero). Both 16-byte UTF-8
vectors match. The raw reader is a second caller witness outside
the selected parent.

## Implementation and comparison

[build.py](build.py) copies the licensed batch-10 harness and vendored
sources under work/. Retain the boxed serde_core probe, expose the
raw consumer, omit memchr 2.8.3's redundant optimizer assumption after
raw search, and give the position routine a slice and index. Isolate the
generic raw-buffer error call and evaluate index before slice. Specialize
the two mutually recursive serde_json 1.0.154 escape routines for SliceRead
in the temporary copy. These are code generation hypotheses. No inferred
private fork or exact crate version follows.

The control leaves the position call exposed to a generic caller and a
small wrapper around parse_escape. Its peek_error uses a GOT call and is
103 bytes. The escape wrapper is a five-byte jump. An intermediate
inline-always parse_escape produced 442 bytes but expanded the recursive
Unicode body to 1,646. Evaluating the slice first produced 85 and 82
bytes for the 82 and 79 byte error wrappers.

[offline.log](offline.log) gives the final 20 disjoint helper FDEs, all
relocation-qualified, none fully raw. 4,862/5,287 raw bytes agree and
4,707/4,707 fixed bytes agree. The 145 masks cover only four-byte
compiler PC32, PLT32 and GOTPCREL fields with addend -4. Compare both
the probe link and target against complete STT_FUNC bodies. Check CIE,
CFI with zero padding and eight LSDAs via the existing tree comparator.
[report.json](report.json) records digests, frames, unwind bytes, selected
parent offsets and helper fields (offset, kind, observed node destination,
raw operand and optional data). Paths match for 14 source Locations.
All line numbers differ and three columns differ, recorded node first.
The 242-byte ErrorCode drops at 0x1daeb80 and 0x5c56a30 share an
object hash but have separate linked copies and different node bytes.
No alternate candidate at either address is counted.

The verifier checks 113 inner destinations in both images, using observed
node addresses as constraints. It records 32 further fields in seven
boundary helpers without proving their destinations equivalent. The
two dispatchers at 0x47562d0 and 0x4756570 have identical object text.
The initial dispatch cells distinguish them. Controls swap cells, redirect
one parent call, exchange switch entries and hex tables, invert fixed
bytes, omit each mask and perturb each linked displacement. No captured
or probe executable runs.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e, LLVM 22.1.2). Locked offline
release builds, ThinLTO, overflow checks, import limit 70, v0 names,
saved objects, five jobs. The script specifies remaps and local patches.

```sh
set -eu
p=research/work-items/RE-010-dex-hip3-json-link
(cd "$p" && sha256sum -c MANIFEST.sha256)
base=$(mktemp -d work/json-link.XXXXXX)
python3 -B "$p/build.py" "$base/control" control
for trial in c d; do
    python3 -B "$p/build.py" "$base/$trial"
    python3 -B "$p/verify.py" "$base/$trial" "$base/control" >"$base/$trial.log"
    cmp "$p/offline.log" "$base/$trial.log"
    cmp "$p/report.json" "$base/$trial/report.json"
done
```

Both fresh builds agree. This is link evidence for existing helpers,
including the [earlier reserve](../RE-002-node115-serde-json-reserve-link/)
and [position](../RE-002-node115-json-read-positions-link/) work.
No registration, new coverage or identity gate requested. Parent order,
source coordinates, transitive callees, runtime-selected CPU paths,
unrelated vtables and whole-image placement remain open. Next follow
the skip-to-escape slow path 0x5c569e0 and reserve growth 0x5c57d00
in this same reader link.

## Extension · Dispatch and growth from the same reader

[dispatch.py](dispatch.py) extends the seven boundary functions above
from d0d31d8743, still on #115. Recheck the complete report, then follow
all 32 edges from those functions in both linked ELFs. Start with
the actual symbol, typed object fields and destination in this build.
The next two levels include 16 then nine further complete functions.
The third level includes six more. Follow both terminal AVX2 bodies
to their source locations and overflow calls as well.

[dispatch.log](dispatch.log) includes the earlier results first.
The 31 **additional** FDEs contribute 8,270/8,597 raw bytes and
8,249/8,249 fixed bytes. Two bodies match raw throughout, at 0x5c569e0
(skip_to_escape_slow, 74 bytes) and 0x5cae3e0 (13 bytes). The other
29 qualify with the same four-byte relocation rules. The verifier
checks every additional CFI record and two additional LSDAs, removes
each mask in turn and corrupts the first fixed byte. Six panic or
formatting literals match, including the 200-byte digit-pair table.
[dispatch.json](dispatch.json) retains the 87 new operands, all
body digests, extents and location comparisons. Locations compare
the suffix from /src/ and retain line/column pairs. The three read.rs
lines and memchr's 1209 versus 1212 differ. The path prefixes and
full Location data remain outside equality.

| Dispatcher | Initial cell | SSE2 | AVX2 | AVX2 inner |
|---|---|---|---|---|
| 0x4756010 | 0x64fdbf8 | 0x47560f0 | 0x4756080 | 0x4755ec0 → 0x4755d40 |
| 0x47562d0 | 0x64fdc08 | 0x4756370 | 0x4756330 | 0x4755c50 → 0x4755ac0 |
| 0x4756570 | 0x64fdc00 | 0x47569d0 | 0x47565d0 | count in body |

The three dispatchers reference cache 0x6500098 through 0x64dfa60
and detection at 0x5cadd50 through 0x64dfa68. Both the cached and
fresh tests use the sign of ax. Check taken and fallthrough LEAs
on js and jns separately. Bit 15 selects AVX2, otherwise SSE2.
Each code path stores a function pointer and tail-jumps through rax.
This is a static choice of possible targets, with runtime CPU state unknown.

An overlapping placement test takes the pinned independent destinations
from [RE-002](../RE-002-node115-memchr-link/linked-comparison.json).
Require the exact unlinked compiler section hashes across the crate
versions before applying the 47 signed S+A-P fields. The 11 shared
functions reproduce 4,408/4,408 bytes without masks. Moving each
destination by eight changes 49 bytes. This subset includes the
two-needle detector from the first report. Count it zero extra times.
No registry or gate change.

After the two builds in the reproduction above run

```sh
for trial in c d; do
    python3 -B "$p/dispatch.py" "$base/$trial" >"$base/$trial.dispatch"
    cmp "$p/dispatch.log" "$base/$trial.dispatch"
    cmp "$p/dispatch.json" "$base/$trial/dispatch.json"
done
```

Both builds reproduce the same result. Five native allocator bindings
are checked by symbol and existing address. Their bodies in this link
remain open, including the 0x5c57d00 reserve path through 0x64df580
and 0x64df590. Eleven fields in 0x5c9af00, 0x1680d00, 0x167e9d0
and 0x5c826c0 are recorded without following them further. The next
question is whether the profile used for the [Hip3 allocator](../RE-010-dex-hip3-allocator/)
can preserve this reader and reproduce both extended-allocation paths.

Replayed 2026-12-22 from builds under two paths of different length. Bodies and
logs are identical; `canonical()` also folds v0 back-references, whose spelling
moves with the crate hash, and the report check ignores the object FDE padding and CIE distance.
