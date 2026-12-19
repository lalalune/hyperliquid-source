# RE-002 · Ordered JSON map clone at 0x15537a0

#11387 / #3929, foundation allocation, vendored-crates dependency.
Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0c49ae0447. ELF virtual addresses, exclusive ends.

## Evidence

[The original same-length candidate](../RE-002-i3929-harness-same-extent-census/)
uses 80-byte buckets. The target uses 104 bytes at 0x1553896 and
0x15538dc and caps capacity at 0x13b13b13b13b13b at 0x1553820.
After the first growth call the target compares one byte to zero
at 0x15538a6. The old candidate compares a dword to one.

The [consumer](main.rs) retains Value and Map clones and a JSON reader.
The [locked build](build.sh) uses the existing content harness with
serde_json 1.0.152, preserve_order, raw_value and unbounded_depth.
It supplies a recursive check of the bucket interpretation.

| Complete body | Raw | Outside fields | Edges |
|---|---:|---:|---|
| IndexMapCore clone [0x15537a0,0x1553948) | 377/424 | 376/376 | +174 to 0x15e76b0 |
| Slice clone_into 0x15e76b0 | 999/1067 | 999/999 | +507 to 0x15537a0 and +759 to 0x15e7460 |
| Bucket clone 0x15e7460 | 450/494 | 450/450 | +286 to 0x15537a0 |

Offsets identify four-byte ELF fields. Both recursive calls name the
same compiled clone. Six relative jump offsets in each helper agree
with 0x469a6c and 0x469a54 respectively. The slice clone calls drop
on a serde_json Value, and the root cleanup symbol names the full
String and Value types. This supports, without uniquely proving,
the generic attribution. Only the first row replaces a comparison.
Helpers were already measured and get no new credit.

## Implementation and comparison

[records.json](records.json) binds the FDEs, STT_FUNCs and actual PC32,
PLT32 and GOTPCREL fields. The root uses twelve four-byte fields.
The two initial loads use addends +12 and -4 for one 32-byte empty
table at 0x63fdc98. Its pointer resolves to sixteen ff bytes at
0x450150. The hashbrown Location at 0x63fe020 identifies
z_vendor/hashbrown-0.15.2/src/raw/mod.rs line 1252 column 9.
Directory prefixes differ. The CFI programs agree apart from trailing
zero nops and the complete root LSDA agrees. No vtable call occurs in
this root. Full CIE, personality, runtime and linked placement remain open.

The [primary lock](probe.lock) and [later lock](later.lock) differ only
in indexmap 2.7.1 versus 2.10.0. Both qualify. Holding indexmap at
2.7.1 and changing only hashbrown from 0.15.2 to 0.15.5 gives a 243-byte
clone with an out-of-line reserve_entries call and line 1283 column 9.
The [negative lock](negative.lock) and full body are retained. This
comparison discriminates those hashbrown releases under the tested
settings. It does not determine a unique IndexMap release.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0
(59807616e, LLVM 22.1.2), default release ThinLTO codegen partition
from the content harness, overflow checks, opt-level 3 and saved objects.
Use cached locked dependencies and fresh output directories. The
programs are never executed.

```sh
p=research/work-items/RE-002-ordered-json-clone
bash "$p/build.sh" a
bash "$p/build.sh" b
python3 "$p/clone.py" a b >work/map-clone-115/replay
diff -u "$p/offline.log" work/map-clone-115/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register.py"
```

Use clone.py a b --write to regenerate [bodies.bin](bodies.bin) and
records.json, register.py --apply to replace the previous entry.
[Offline results](offline.log) give build variant, VA, source length,
target length, raw and fixed equal bytes and qualification. Unequal
lengths have no aligned counts. Require two builds to agree, reject
both one-byte boundary shifts, dropping each field separately and
flipping a low bit at each fixed root byte.

## Results and limitations

The growth helper at 0x14cab60 and bucket drop at 0x15e0ba0 also
qualify. Remaining differences in object vs target lengths include
RawTable clone 450 vs 436, map cleanup 299 vs 315, Value drop 169 vs
529, vector clone 677 vs 723 and reserve 127 vs 142. No gate change.
Next test whether the same builds distinguish the RawTable clone's
inlining context at 0x1552bf0.
