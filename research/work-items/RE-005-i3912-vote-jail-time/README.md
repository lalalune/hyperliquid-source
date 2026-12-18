# RE-005 #3912 · VoteJail timestamp in owned serde Content

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question was whether the VoteJail field takes the single timestamp
wrapper of the direct reader when replayed through ContentDeserializer.
Register two new vendored serde specializations under foundation,
0x5743a60 and its parent 0x5793fc0, totaling 3,995 bytes.
The Action visitor at 0x579ddb0 already belongs to
RE-010-i3912-direct-action-decoders-wave2. No gate changes.

## Observed

The same build also qualifies the complete existing Content enum
reader at 0x569f170, CSignerAction visitor at 0x59febd0 and variant
seed at 0x567fee0 outside their object relocations. The verifier
follows the reader's 0x569f32c call to the visitor, then the two
calls at 0x59febe5 and 0x59fec80 to the seed and the exact compiled
struct_variant below. This binds the label to the action through
the selected call edges. No new credit for those three bodies.

At 0x5793fc0..0x5794da9 the identifier comparisons use adjacent
`signer` and `jail_until` at 0x93a40b and 0x93a411. The two paths call
0x5743a60 at 0x5794428 and 0x5794626, bracketing the calls to 0x57407d0
at 0x57944ad and 0x57945b3. The latter 235-byte body also matches the
compiled signer reader outside its relocation fields. This revisits the
negative in RE-008-alt-state-type-decoders while keeping that result intact.

0x5743a60..0x5743c12 inspects tag 19 at most twice. Each path calls
0x579ddb0, at 0x5743aa1, 0x5743ae6 or 0x5743b3c. Four other references
use the release slot 0x64df4a0, relocated to 0x635de30. The last is
unwind resume 0x63f0a50. The 434-byte FDE has 410 raw and 402/402
equal fixed bytes. The same build's inner visitor at
0x579ddb0..0x579e236 has 1,075 raw and 1,054/1,054 equal fixed bytes.
Its dispatch table at 0x9312c8 has four relative destinations which
match the four offsets in the object. The 3,561-byte struct_variant has 3,246 raw and 3,197/3,197 equal
fixed bytes and a matching dispatch table at 0x93108c. Its 91
relocations include calls to the field reader at 0x59ff840 and
MapDeserializer::end at 0x57ae650. All three functions agree on
all CFI rows and raw LSDA bytes. See offline.log for extents and controls,
census.json for every operand and bodies.bin for both new compiled bodies.
Only the four-byte PC32, PLT32 and GOTPCREL relocation fields from the
whole STT_FUNC sections are masked. All their destinations are checked.
After resolving symbols in each build, only the transient .llvm.
suffix of helper names is omitted from the saved edge labels.

## Interpretation and controls

A two-layer Time(InnerTime(NaiveDateTime)) model accounts for both
unboxings of Content::Newtype with the same chrono visitor on the
ordinary, singly boxed and doubly boxed paths. The names describe the
experiment. Optimized code does not recover original Rust type names.
The source retains direct MessagePack readers and Address and error
specializations to set inlining context. Stock serde gives a 3,888-byte parent with
MapDeserializer::end inlined. One inline(never) on that method in
a scratch copy of serde recovers the target call and body length.
It leaves the newtype and visitor comparisons intact.

With stock serde, using just InnerTime gives a 112-byte specialization and no 434-byte
reader. Four codegen units retain the visitor but give a 370-byte
reader. Six units retain the exact 434-byte reader but the visitor
falls to 383 bytes. Five units with the hint match all three, twice. The verifier rejects
both shortened and extended bounds and every single byte XOR 1,
checking relocation destinations as well as the fixed comparison.

## Replay

From the repository root, with fresh output directories. The first
build supplies the locked dependencies of the existing rmp 0.8.14
control. The script uses the H160 reader from the MIT reconstruction
through the fixed-width types in bytes.rs, serde 1.0.229, chrono 0.4.38,
rmp-serde 1.3.0 and rustc 1.95.0 with overflow checks, opt-level 3
and ThinLTO. Python 3.12.3, pyelftools 0.33, Capstone 5, binutils 2.42.
Static analysis only. Neither probe nor capture runs.

```sh
p=research/work-items/RE-005-i3912-vote-jail-time
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh28-control --build --control
for i in nested repeat standard single four six; do
    bash "$p/build.sh" work/fresh28-control "work/v28-$i" "${i/repeat/nested}"
done
python3 -B "$p/census.py" work/v28-{nested,repeat,standard,single,four,six} >work/check28t.log
diff -u "$p/offline.log" work/check28t.log
objdump -d -Mintel --start-address=0x5793fc0 --stop-address=0x5794da9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5743a60 --stop-address=0x5743c12 artifacts/node/115/hl-node
```

## Outstanding

The chrono parse_internal callee
at 0x1620be0 is 2,888 versus 2,938 compiled. The verifier checks this
negative, the visitor's other available helper bodies and GOT targets.
It leaves the cold visit_byte_buf body at 0x579d220, the date-format
items, diagnostic data, vtable contents, allocator and unwind internals,
recursive helper relocations and final link placements open. The supporting
visitor and callees receive no new bytes here.
