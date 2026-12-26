# RE-011 · #3917 · Pretty JSON writer at 0x5afebd0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static input at `6085dd8fa5fde9b08d9656354fdce13d1ee2c067`. No node execution.

## Question

Can the last indented JSON writer in the [release comparison](../RE-011-i3917-bridge-json-release/)
be reproduced with serde_json 1.0.152? The [original probe](../RE-001-node115-list-writers/)
used 1.0.154. The broader [release audit](../RE-011-i3917-bridge-identity-closure/)
found that release inconsistent with other #115 panic positions.

## Result

Two fresh builds with 1.0.152 produced the same 402-byte unlinked body
as the original probe. Both compiled unwind records compare equal with
the target. The inferred type is the probe's `UsdMove` with fields
`destination` and `usd`, written by serde_json's `PrettyFormatter`.
This does not distinguish between releases that emit the same code here.

| Check | Result |
| --- | ---: |
| Direct raw comparison before placement | 355/402 bytes |
| Outside the 13 four-byte relocations | 350/350 bytes |
| After placement using the prior census | 402/402 bytes |
| Compiled referents matching under the earlier judge | 12/13 |
| Flips rejected, one per unlinked byte | 402/402 |

The [record](record.json) preserves the unlinked bytes, all fields and
their compiled referents, unwind data and the placed body. For each PC32,
PLT32 or GOTPCREL operand the verifier recomputes the displacement from
the original census destination and the compiled offset and addend.
No bytes are masked in the final comparison. The two indirect calls also
check the GOT endpoints. The build maps the vendored crate path to the
#115 prefix. Both `src/ser.rs` positions, 664:42 and 2022:9, come from
compilation. Changing either line, dropping a relocation or truncating
the body fails verification. The path prefix and placements are taken
from earlier #115 evidence.

At +228 the compiled `serialize_entry` differs from the code at
`0x507d670`. The earlier census also reported a different callee.
Helper comparisons use the release judge's relocation exclusions. This
packet resolves the writer's release question only. No helper, function
owner, progress gate or whole-node link claim changes.

## Reproduce

From the repository root, with fresh directories under work, run

```sh
p=research/work-items/RE-011-i3917-bridge-pretty-amount
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_BUILD_JOBS=3 JEMALLOC_OVERRIDE=/usr/lib/libjemalloc.so
for n in 1 2; do
    bash "$p/build.sh" "work/r$n"
    python3 -B "$p/verify.py" "work/r$n/raw.gz"
done
python3 -B "$p/verify.py"
```

The local jemalloc path satisfies the allocator build script. The capture
linker saves post-LTO objects and never links or runs the fields binary.
The original stage script changes dependency paths and versions in an
isolated tree. The script compares the resolved lock with [used.lock](used.lock).
Its only difference from the original lock is 1.0.154 to 1.0.152.
The fields package uses three units, ThinLTO, overflow checks, opt-level 3
and v0 symbols. Source and dependencies keep their original inline hints.

The [offline log](offline.log) includes both builds and the saved replay.
Pass `--write` with a fresh capture to regenerate the record. Cross-build
comparison ignores build-specific object filenames, LLVM suffixes,
anonymous data labels and crate disambiguators. The function paths, data
contents, instructions, relocation descriptors and unwind record must agree.
