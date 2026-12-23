# RE-012 #3927 · Startup path set collection and sort cleanup on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 7f21f18d2f99514a8d8d5c84635931ecb883bada plus this change.
Only static target inspection. The generated probe is never executed.

## Question and changes

Does the second path collection protect both sorts with the same cleanup?
The [earlier listing comparison](../RE-009-node115-checkpoint-listing/README.md)
left unwind and placement open. The catalogue already assigns both 274-byte
callers to storage/rust-alloc with 256 raw equal bytes each. Its 20-byte field
counts differ from this object's 28. No new code window or gate is requested.

In src/node115-startup-sorted-admission, lib.rs exports collect.rs.
The existing admission dependency supplies View. The original adapter admits
supplied joined bytes and preserves duplicates. The new function consumes
the earlier pair set, projects the requested flag and collects a path set.
This connects the [pair projection](../RE-012-node115-part-node-runtime-12-proof/README.md)
to the second set boundary. tests/collection.rs checks both views at eight
retained sizes including 20 and 21, opposite flags on identical keys, rejected
rows, lexical order, allocation addresses and spare capacity. These are
source observations. They assume the pinned standard library.

## Observations

offline.log contains the object hex, actual ELF relocation symbols, types,
addends, calls and exception data. The verifier parses .eh_frame entries
at the indexed VAs and decodes whole caller ranges. The 0x15b57a0 peer
independently supplies the six common destinations. Both GOT slots have
RELATIVE relocations and the resume PLT stub resolves via .rela.plt.
The remaining PLT32 field at +67 is assigned by the linked vector symbol's
two flag branches. The target vector FDEs at 0x153f470 and 0x1540a40
test bit zero or compare against one at +104 and +464, branching on
inequality. For valid booleans these select true and false respectively.
In the rebuilt directory producer the second JE skips retention. In the
other producer it enters retention. The verifier checks the length load
on the retain arm and conditional disposal arm separately.

Both objects have 248/274 raw equal bytes. All 246 non-field bytes agree
per caller. Each of seven four-byte fields satisfies S + A - P using
the peer or producer binding and A = -4. This checks signed values without
patching either image. The resulting 548/548 comparison assumes those
placements. It does not reconstruct linker layout.

Each caller compares the count with 21 at +199. Below the unsigned cutoff
the sort arm calls insertion sort at +221. At or above it calls through
the drift slot at +242. Both return to the bulk path. In both 20-byte
exception tables the sole cleanup interval is [205,248), landing at +253
with action zero. Thus both sort calls share cleanup, while the producer
and bulk calls lie outside that interval. The pad saves the exception,
calls the Vec<String> drop helper at +261 and resumes unwinding at +269.
This interpretation follows the object symbols and peer call addresses.
All ten decoded frame rows per caller agree with the linked probe.
Candidate evidence for the coordinator is the two LSDA ranges at 0x17f458
and 0x17f46c, 40 bytes total, subject to data ownership review.

## Replay

Use a fresh work directory. Rust 1.95.0 (59807616e), Capstone 5.0.7,
pyelftools 0.32. build.sh builds only the pinned allocator package from
the existing offline dependency graph, compiles vendored anyhow 1.0.86
with std and uses the MIT listing fixture and shared sort root. The scratch
fixture replaces its two wrappers with calls to this exact Rust unit.
Generic sharing is enabled for the upstream sort via crate-scoped bootstrap.
The standalone offline listing manifest lacked cached anyhow. Vendored
compilation produced warnings. No external fetch was needed.

```sh
set -eu
p=research/work-items/RE-012-node115-part-node-runtime-15-proof
s=src/node115-startup-sorted-admission
w=$(mktemp -d work/p15.XXXXXX)
bash "$p/build.sh" "$w" >"$w/build.log" 2>&1
python3 "$p/verify.py" "$w" >"$w/check"
cmp "$w/check" "$p/offline.log"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir "$w/tests" -- --test-threads=1 >"$w/tests.log" 2>&1
grep -E '^(test |running )' "$w/tests.log" | cmp - "$p/tests.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Baseline make doctor and make verify passed. The verifier rejects a
landing-pad byte change, swapped producer, cutoff bit flip and GOT
displacement bit flip for each caller. Two object generations agreed.

## Negative results and limits

A standalone retention probe inlined the collector. A separate module
in the listing fixture yielded 269 bytes. Including the unit at crate
root gave 274 bytes but default ThinLTO and import limit 60 produced
`ffff011000e7010000e70111fd0100f8011a0000`, covering only [231,248).
Limit 5 gave 287 bytes. Limit 30 reproduced both exception tables.
This is a compiler experiment. Original flags remain unknown.
The vector helpers measure 679 and 680 versus 832 bytes each, so only
their predicates support binding here. No native execution, live listing,
panic reachability, allocator identity, entire unwind section, or
whole-node equivalence is claimed.
