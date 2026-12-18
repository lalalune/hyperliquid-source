# RE-005 #3912 · SetBole fields at 0x526f480, 0x5270eb0 and 0x52ff960

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The action-wire question is how the three eight-byte fields of the
`rl` arm and the `b` arm encode absence. Three rmp-serde 1.3.0 dependency functions
belong to foundation / vendored-crates. No gate change.

## Evidence

ELF virtual addresses, exclusive ends. The verifier compares both
[SetBole caller bodies](../RE-010-alt-action-serializers/) to the
original unplaced excerpts and checks the field call and key relocation
records against the actual instructions. The two callers pass the same
keys and value offsets. The raw instructions are in [offline.log](offline.log).

| Caller FDE | pmbm +0x48 | ubglm +0x50 | ubulm +0x58 | Callee FDE |
|---|---|---|---|---|
| 0x53adbb0..0x53aed86 | 0x53ae3e4 | 0x53ae438 | 0x53ae48f | 0x526f480..0x526f545 |
| 0x53aafb0..0x53abbe4 | 0x53ab705 | 0x53ab759 | 0x53ab7b0 | 0x5270eb0..0x5270fe4 |

Both limit helpers take the field pointer in r8 and preserve it in r15.
After the optional key write, `49 8b 17 48 85 d2` at 0x526f4b9 and
0x5270ee9 loads and tests one full word. Zero branches to 0x526f4ec
or 0x5270f15, with nil stores `c6 04 30 c0` at 0x526f4f9 and
0x5270f31. Otherwise the word reaches write_uint at 0x57cfd20 or
0x57d00b0. The second nil path has two capacity checks and calls
finish_grow. Neither body tests a separate 32-bit presence tag.

The same 0x53aafb0 caller passes SetBole (0x9250aa), index 2 and b
(0x92466b) to 0x52ff960 at 0x53ab216. After emitting the one-entry
map and the variant name, 0x52ff9c1 compares the payload word with
0x8000000000000000. Equality leads to the nil store at 0x52ff9e6.
Otherwise 0x52ffa01 and 0x52ffa05 load pointer and length at +8 and
+16 for the second write_str call at 0x52ffa0c.

## Implementation and comparison

[limits.rs](limits.rs) isolates this arm from the repository serializer
model. The seven keys and field order follow the existing SetBole model.
The driver instantiates an owned Vec serializer and the fallible writer
from to_vec and to_vec_named. The Vec of words keeps reserve generic.
The nonzero word is a layout inference. This does not identify a source
type, prove an allowed business range or establish decoder behavior.
The other four fields are compilation context. No parent credit.

For each build the verifier selects the compiler callee through the
three literal and call pairs. The Option<u32> control from the existing
model gives 199 and 310 bytes. Option<NonZeroU64> gives 197 and 308.
These are two distinct whole FDEs with 188 and 296 raw equal bytes,
185 and 292 fixed equal bytes, zero fully raw matches. Both clean
builds agree on object hashes, function sections, comparison records
and all seven PLT32 fields. Each mask covers four bytes with addend -4.
[census.json](census.json) preserves the raw differences and call
bindings. The checker rejects both size changes and a bit flip at
every position. Operand checks use measured destinations. No link
prediction or vtable dispatch is claimed. Both limit functions have 12
matching interpreted CFI rows and no LSDA.

[variant.rs](variant.rs) passes runtime name, index and tag arguments
so that rmp-serde retains the full newtype variant interface. The
five-unit build with Option<Text> matches [0x52ff960, 0x52ffb67)
on 501 of 519 raw bytes and all 495 fixed bytes. Its six PLT32 fields
use the same checks. There are 16 equal CFI rows and no LSDA.
The bare String control emits 520 bytes and shares the failure return
block differently. The Option<u64> model in the existing SetBole
serializer gives 574 bytes and calls write_uint in place of the second
write_str. The result supports optional text without identifying the
wrapper or its validation rules. The compiler edge here comes from
write_named, with the target tag checked in the full SetBole caller.

Across three whole functions, 985/1,024 bytes match raw and 972/972
match outside 13 relocations. Each FDE counts once. All three are
relocation-qualified and none is raw-identical.

## Reproduce

From repository root on Linux x86-64, reference d9b6bf8ebf, Python
3.12.3, pyelftools 0.33, GNU binutils 2.42 and rustc 1.95.0
(59807616e). Reuse the locked liquidate-rmp control dependencies or
build them as below. Use fresh output directories. Static checks only.

```sh
d=research/work-items/RE-005-i3912-bole-limit-fields
sha256sum artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/stable9-control --build --control
for i in a b u32; do bash "$d/build.sh" work/stable9-control work/limit18-$i "$i"; done
for i in a b; do bash "$d/build.sh" work/stable9-control work/variant18-$i text; done
for i in string u64; do bash "$d/build.sh" work/stable9-control work/variant18-$i "$i"; done
python3 -B "$d/census.py" work/limit18-{a,b,u32} work/variant18-{a,b,string,u64} >work/replay18.log
diff -u "$d/offline.log" work/replay18.log
objdump -d -Mintel --start-address=0x526f480 --stop-address=0x526f545 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5270eb0 --stop-address=0x5270fe4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x52ff960 --stop-address=0x52ffb67 artifacts/node/115/hl-node
```

Append `--write` to regenerate the comparison or `--register` to use
register_census_delta with the owning dependency shard, then make catalogue.

## Results and limitations

The same build matches reserve at 0x5963a10 and finish_grow at
0x5963650 outside their own relocations. Both write_str and write_uint
pairs have different extents in this build. The verifier rechecks the
four [separately linked RE-002 excerpts](../RE-002-node115-rmp-encode-link/)
against the ELF, including their recorded destinations. Those comparisons
give no same-build helper credit. Transitive calls, complete unwind
sections and whole-node identity remain open. Next compare the corresponding
decoder fields before changing the shared payload model.
