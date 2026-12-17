# RE-012 #3927 · Which suspended reads release their timers?

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base deee1c1b9f3eb5912c881a6dbfc45684dd851662. Non-UI, offline only.

## Evidence

The preceding queue-timeout-drop comparison stopped at the inner call.
Here 0x2ca40d0 checks +0x401 for 3. Stage 3 at +0x200 passes +0x208
to 0x2c92940, stage 5 passes +0x240 to 0x2c91ef0. Each helper checks
two suspension tags, releases the counted driver and timer only for
(3,3), then clears a byte even on unwind. Both return to stream cleanup,
with extra stage 5 buffer handling. Header/body names are inferred.
Offsets are relative to the inner operation, instruction VAs map to
file offsets by subtracting 4096. offline.log includes raw instructions,
FDEs, tool versions, GOT resolutions, compiler output and fixture results.

Independent MIT read.rs extends the previous outer.rs projection in one
rustc input (outer.rs followed by read.rs). No Cargo
dependencies. Opaque gaps specify observed offsets only. Tests exercise
400 read cases and 20 outer cases per profile including timer panic.
Inactive fields are inert fixture storage. The complete compiled bodies
check flag stores and landing paths beyond the observed test counters.

## Comparison and controller handoff

Both direct external timer builds failed extent at 143 bytes. With the
existing local helper boundary, two builds agree on sections and relocations.
Each matches 121/141 before placement, 141/141 after six ELF relocations.
No masks. Rejected 14 changed instructions, 282 byte changes and 12 wrong
addends. results.json gives hashes, bindings and lengths. Propose both
placed compiler hex files at offset zero as rust-core drop glue in
node-runtime context. Base registry has no overlap.

* Stage3.hex [0x2c92940,0x2c929cd)
* Stage5.hex [0x2c91ef0,0x2c91f7d)

Replay from root with the logged Linux toolchain and GNU binutils

~~~sh
set -eo pipefail
p=research/work-items/RE-012-node115-peer-response-queue/receive-drop
t=$(mktemp -d)
python3 -B "$p/check.py" "$t" | sed 's/ *$//' | diff - "$p/offline.log"
for f in Stage3.hex Stage5.hex results.json; do cmp "$t/$f" "$p/$f"; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

No captured execution, full layout, helper implementation, LSDA or gate
claim. Next connect the receive caller to stage-specific cancellation and
stream release, including the zero capacity branch.
