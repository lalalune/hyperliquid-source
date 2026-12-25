# RE-005 #3907 · Static wire error payload allocation failure

Serialization on Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d5f03f761b0f3a6c783c49c1cab5d845b85bcbbc. ELF VAs throughout.

## Evidence

wire-payload-alloc stopped at a layout symbol for 0x141e251. Here the
reader link uses real toolchain archive bodies on that edge. The original
std take_box remains 76 vs 65 bytes. Its final 16 bytes start at
0x5ca623c vs target 0x5ca6231. Both supply 8 and 16 to handle_alloc_error
via different slots. The two successive wrappers exchange rdi and rsi
twice. rust_oom packages the restored pair on the stack, and a short
backtrace wrapper calls 0x5c81140 directly.

The closure loads the hook from 0x64fffb8 (eight bytes in NOBITS with
no relocation) and selects the default on zero. Both arguments are
reloaded before the indirect call at 0x5c81164. A returning hook leads
through process::abort and abort_internal to abort@GLIBC_2.2.5. No
runtime hook value or actual out-of-memory event is inferred.

## Reproduce

From repository root with work/ present. Uses wire-std-link build and
link flags, wire-locations Rust inputs, installed licensed Rust archives
and system DSOs. Tool versions, input identities, raw bytes, slot addresses
and two equal graph hashes are in offline.log. No captured execution.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-payload-oom
    python3 -B "$d/check.py" >work/i39oom.check
    cmp work/i39oom.check "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Comparison and limits

Seven complete target FDEs have 125/136 raw bytes equal. Three are exact
(0x5c9af00, 0x5c78370, 0x5c9b050). Three more differ only by GOT
displacements to resolved destinations. The closure has only displacement
differences but remains open on the fallback. Only RIP disp32 fields of
the four indirect calls in CALLS, the two hook loads and the final abort
import are allowed to differ. Adjacent slots, changed branch and changed
hook call are rejected. The direct calls match without masks.

The default hook has 360 linked vs 357 target bytes. Placement at
0x5c9ad9a overlapped rust_oom by two bytes in LLD. Moving that whole
section back 16 bytes preserves both bodies for inspection. Its relocation
therefore differs and it receives no aligned credit. See the excluded row.
These are shared Rust dependency comparisons. No registry addition,
gate, unwind, whole-ELF or runtime claim. Next isolate the default hook's
first divergent basic block and compare its dispatch table.
