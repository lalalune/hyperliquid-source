# RE-010 #3920 · MainOrHip3 helper and data bindings

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9799616e0d. Static ELF virtual addresses with exclusive ends.
Can the same probe explain the referenced code and data of the three
readers whose basic blocks occur in different orders?

## Evidence

The [dispatch diagnostic](../RE-010-dex-hip3-dispatch/) paired the
instructions, including switch and exception edges. Replaying it still
fails all three complete byte comparisons. The table counts references,
including repeats. Each row accounts for 175 object relocations.

| FDE | Raw | Fixed differences | Qualifying helper | Gap | Data | Switch base | Import |
|---|---:|---:|---:|---:|---:|---:|---:|
| 0x1c31270..0x1c34292 | 9765/12322 | 1893 | 100 | 8 | 56 | 5 | 6 |
| 0x1e14ba0..0x1e16bf9 | 7060/8281 | 576 | 93 | 24 | 46 | 1 | 11 |
| 0x4ae7bd0..0x4aeabf2 | 9766/12322 | 1892 | 101 | 7 | 56 | 5 | 6 |

The two MessagePack readers share a compiled body. Their 131 references
with different bases divide into 79 with two qualifying helpers, 45 data
references, five switch bases, one option edge and one sequence edge.
The sequence edge at object +5309 calls 0x1865570 versus 0x48398b0.
Only the latter matches the 2,202-byte visitor built here. The
[16-unit probe](../RE-010-dex-hip3-low/) explains the other 2,230 bytes.

Both use GOT 0x64e4b48 for the variant visitor and 0x64e4b50 for its
field visitor. These are distinct rmp_serde any_num specializations at
0x3405df0 (658/711 raw) and 0x344d750 (671/705). The Expected tables
at 0x641ce90, 0x6420058 and 0x64978f8 all use the same 23-byte raw-equal
formatter 0x5c4f180. The JSON table at 0x6427170 instead selects
0x2c7d0b0. The three separate LocalKey accessors at 0x1879450, 0x1d92440
and 0x484e0a0 agree on the RandomState KEYS offset -1104.

The two any_num entries subtract 0xc0 from the zero-extended marker
and compare the result unsigned with 0x20. Tables 0x7761e8 and 0x783368
contain 33 signed offsets each, for markers 0xc0 through 0xe0. The probe
checks all 66 against compiler relocations into instruction starts.
Swapping the first two entries fails both comparisons. The two bodies
share the 0x64622f0 short-read descriptor and have 23 direct call
references to 20 additional visitor bodies. Those qualify at 2,058/2,437
raw bytes with CFI and applicable LSDA checks. The JSON Expected method
at 0x2c7d0b0 references the 31 bytes `struct variant MainOrHip3::Hip3`
at 0x7d1cf9. All three bodies reproduce exactly at observed placements.

## Implementation and comparison

[verify.py](verify.py) follows local and external symbols, including
.text.unlikely for JSON peek_invalid_type at 0x1d76fd0 (742/775 raw).
Of 109 distinct referenced helper FDEs including methods, 102 qualify
in this build. Their complete STT_FUNCs match 113,709/122,026 raw bytes
and all 113,353 bytes outside relocation fields. Only 0x5c4f180 matches
raw throughout. The checks compare CIE, CFI allowing zero padding and
applicable LSDA bytes. The helper masks come from object relocations
including seven GOTTPOFF relaxations checked by byte_progress. A flipped
fixed byte fails in each body. Helper placements beyond the paired
reader edges remain open except for the specific checks below.

The two calls to Option of Hip3StarState reach 0x22a3a80 and 0x4d42b50.
Each has a five-byte jump in the object where the target has 241 bytes.
Following that extra jump gives a qualifying deserialize_option body
(233/241 raw at each target). Its +83 operand selects the short-read
descriptor at 0x641ccb0 or 0x6497718. Its +158 operand selects the same
5,519-byte inner reader as the corresponding parent, 0x193bac0 or
0x49545d0. Swapping inner destinations survives masking and fails
placement. This independently reproduces the [option result](../RE-002-node115-rmp-hip3-star-option/)
within the parent build. Both extra jumps stay in the seven direct gaps.

The other four gaps are JSON peek_error (207 versus 102 at 0x1d75420),
StrRead parse_str (1,069 versus 619 at 0x5c56b60), and two allocator
symbols without local object bodies at 0x6355830 and 0x635de30.

[bindings.json](bindings.json) stores edges as object field offset,
target field offset, referenced base, resolved destination and class.
It preserves each helper comparison, 48 distinct data bases, ten local
GOT bindings and both option comparisons. The reader placements use
observed addresses from [flow.json](../RE-010-dex-hip3-dispatch/flow.json).
Switch targets, LSDA landing pads, caller edges and the original raw
comparisons replay there. Changes to an opcode, switch destination or
landing pads fail. No credit for a block permutation or additional
registration for helpers. No gate change.

## Reproduce

From the repository root on Linux x86-64 with Python 3, pyelftools 0.33
and Capstone 5.0.7, using fresh names under work/

~~~sh
p=research/work-items/RE-010-dex-hip3-bindings
(cd "$p" && sha256sum -c MANIFEST.sha256)
for k in hips1 hips2; do
    python3 "$p/build.py" "$k"
    python3 -B "$p/verify.py" "$k" >work/"$k".log
    cmp "$p/offline.log" work/"$k".log
done
~~~

[build.py](build.py) adapts the prior MIT dispatch build using its
locked batch 10 source, serde_json 1.0.152 and Error drop consumer.
Rust 1.95.0 offline release, five jobs, checked overflow, ThinLTO,
24 library codegen units, import limit 70, v0 symbols and save-temps.
Remapping rmp-serde 1.3.0 as well reproduces the eight decode.rs
source descriptors. Without it the probe had a 79-byte path versus
61 bytes. The two format strings move 18 bytes within the object pool.
Both payloads are checked against the ELF. Two builds reproduced the
[raw output](offline.log) and report. Use --write after the build name
to regenerate. Numeric LLVM suffixes are removed from the report.
Neither the probe nor captured binaries run.

## Remaining scope

The visitor identities are inferences from the compiled types and
bindings. The original build graph, nested relocations, runtime behavior,
full component denominator and all three reader byte comparisons remain
open. Next isolate the placement of the duplicate-field blocks while
preserving the two numeric visitor edges and distinct sequence targets.
