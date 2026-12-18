# RE-010 #3920 · MainOrHip3 cleanup from the lower JSON dispatcher

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One rust-core dependency window under foundation. Static comparison
of Rust drop glue reached from dex-registry. No gate change.

## Edges and boundaries

The [JSON dispatcher](../RE-010-dex-hip3-dispatch/) at 0x2bc2ec0
has three calls to 0x2c96420 at rel32 offsets +543, +761 and +804.
The dispatcher still qualifies in the cleanup build. All three object
references select the same drop_in_place symbol for MainOrHip3.
Within that destructor the calls at fields +198 and +783 name the
same optional Hip3StarState drop, including the unwind path.

| Exclusive interval | FDE / LSDA | Raw | Outside fields |
|---|---|---:|---:|
| 0x2c96420..0x2c9675e | 0x1192ab8 / 0x272b28 | 720/830 | 714/714 |
| 0x2ca1620..0x2ca16c5 | 0x1194b3c / 0x273cd8 | 138/165 | 137/137 |

Both use CIE 0x103d604. The 165-byte optional drop also qualifies
against the [encoder helper](../RE-010-dex-hip3-option/) at
0x4e51e10 after masking. Its two tree edges here are 0x2475590 and
0x246fde0, and the remaining map cleanup is 0x2c81fa0. Those three
destinations differ in the encoder. No second registration for that
shape, compiler copies or the dispatcher.

## Reproduce

Run from the root with Linux x86-64, pyelftools 0.33 and Rust 1.95.0

~~~sh
p=research/work-items/RE-010-dex-hip3-dispatch-drop
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-dispatch-drop.log
cmp "$p/offline.log" work/dex-hip3-dispatch-drop.log
objdump -d -Mintel --start-address=0x2c96420 --stop-address=0x2c9675e artifacts/node/115/hl-node
~~~

[census.py](census.py) starts from the MIT [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
tree 57e91ce9b22f80b660fb485142bc06f693b09b9b. It keeps the dispatcher
probe's serde_json 1.0.152 selection and Error destructor consumer. It
removes only the contexts and jsons calls for Hip3StarState from the
temporary dex module. Both source paths are remapped. Use locked offline
Cargo, five jobs, release overflow checks, ThinLTO, 24 library units,
v0 mangling, save-temps and import limit 70. Retaining both standalone
consumers produced an 863-byte destructor which tests the optional niche
before dropping the bare field. The matching code delegates that test to
0x2ca1620. These are observations about sharing and layout. They do not
identify the original set of consumers.

## Comparison limits

The driver checks each whole FDE against its STT_FUNC, CFI, LSDA,
and target-relative placement. Only the actual four-byte object fields
are masked, 29 and seven respectively. Entry damage and omission of
each relocation break qualification. Selected damaged call, jump,
GOT and data fields pass masking alone and fail placement. The two
Locations at 0x64459b0 and 0x6445938 reference hashbrown raw/mod.rs at
2489:9 and 169:43. Eight additional connected bodies qualify. The tree
helpers at 0x246fde0 and 0x2475590 differ by 14 bytes outside fields,
0x24465c0 differs by 766 and 0x2444c50 has a different extent.
The allocator and unwind runtime, transitive bindings, original type
names and whole-binary identity remain open.

[Object bytes](bodies.bin) cover only the 830-byte root. See
[census.json](census.json) for differences, placement constraints,
caller, optional drop and helpers, and [offline.log](offline.log)
for compact counts. LLVM module suffix normalization is report-only.
