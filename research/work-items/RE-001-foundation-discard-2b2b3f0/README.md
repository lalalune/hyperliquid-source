# RE-001 #3906 · File marker discard poll at 0x2b2b3f0

Foundation allocation, Tokio 1.53.1 dependency. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against the repository at 4256faeeea. No node,
visor or linked probe execution. No gate change.

## Question

Does the worker at base/src/fu.rs:256:23 return a result like the one
at 252:32? The [previous comparison](../RE-001-foundation-marker-poll-2b27960/)
found two reversed register clears when the worker discarded the
helper's error and returned Ok(()). A closure returning unit now
reproduces both clears and the smaller Stage destructor in one build.

## Evidence

All addresses are ELF virtual addresses. Slot 0x644a140 points to
[0x2b2b3f0, 0x2b2b8de), FDE 0x1180170. The four signed entries at
0x604914 select poll offsets +0x77, +0xf3, +0xbb and +0xca. The check
at 0x2b2b580 diverts an empty capture to the repeated-poll failure.
The fallthrough loads the pointer and length from +0x48 and +0x50.
At 0x2b2b5c1 RDX receives [0x63fc108](../RE-001-node115-loc-edge-2b2b5c1/),
the caller Location. The call at 0x2b2b5cb uses slot 0x64e09e0
which resolves to [0x1505a50](../RE-009-node115-restore-publication-staging/).
Only a nonzero return takes the indirect call through the first
table slot at 0x2b2b5dc. The allocation release checks the capacity.
At 0x2b2b690 EAX clears first, then ECX. The tail jump with field
at 0x2b2b73b reaches 0x2b39820.

Two independent locked builds agree on the full 1,262-byte STT_FUNC,
all bindings and the 140 bytes of LSDA at 0x263ebc. 1,033 bytes agree
raw and 1,028/1,028 agree outside 57 four-byte fields and six TLS
opcode bytes. The object contains 27 GOTPCREL, 16 PC32, 8 PLT32,
4 TPOFF32 and 2 GOTTPOFF fields. The two initial-exec loads/adds
relax to immediate move/LEA at -0x1130. The local-exec offsets
are -0x460 and -0x458. The comparison checks the actual destinations,
the dispatch entries, diagnostic strings and Tokio Location suffixes
and coordinates. The CIE personality slot, FDE start, CIE pointer
and LSDA pointer are resolved separately from the remaining unwind
bytes. [offline.log](offline.log) records both builds and the controls.

| Direct helper | VA | Raw / bytes | Outside fields |
|---|---|---:|---|
| Cell drop | 0x2aae3b0 | 150/188 | equal |
| cancel_task | 0x2b32cf0 | 431/522 | equal |
| Stage drop | 0x2aad5d0 | 170/186 | equal |
| completion | 0x2b39820 | 755/902 | equal |
| poll guard drop | 0x2aaf7d0 | 212/255 | equal |

The poll, Cell, cancellation, guard and completion bind the same Stage
symbol. The verifier checks all five bodies, their field destinations
and completion unwind data. Only the poll is registered. The completion
already has a copy entry sharing code with 0x2b36dd0.

## Interpretation and controls

The model captures an owned string and immediately drops the error
before returning unit. This explains both the return path and Stage
layout. The exact Rust type and original compiler flags remain unknown.
The previous Ok(()) model differs at +0x2a1 and +0x2a3 and has a
209-byte Stage. With default inlining the unit model gives 1,080 bytes
with five calls to Core::set_stage. Setting LLVM's inlining threshold
to 240 on the blocking rlib yields the qualifying body. A redirected
Stage or completion passes the field-only comparison and fails the
binding check. Each one-byte low-bit flip, truncation and extension
is rejected.

The worker is an ABI probe. Its worker.rs:28:20 Location differs from
the target. No alias or implementation claim for 0x1505a50 is made.
The error vtable, erased waker, remaining callees, non-completion
helper unwind metadata, linked data and component identity remain
open. Next trace the error table returned by 0x1505a50 and its
first-slot destructor.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0
(59807616e, LLVM 22.1.2), binutils 2.42, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Use fresh build directories.
The shell and marker packets supply the locked inputs and negative
control. build.sh compiles the two rlibs with one codegen unit,
opt-level 3 and overflow checks followed by a ThinLTO driver.

```sh
s=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
m=research/work-items/RE-001-foundation-marker-poll-2b27960
p=research/work-items/RE-001-foundation-discard-2b2b3f0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in "$PWD"/work/discard-{A,B}; do
    bash "$s/build.sh" "$d"
    bash "$s/result.sh" "$d"
    bash "$p/build.sh" "$d"
done
bash "$p/build.sh" "$PWD/work/discard-B" --default
bash "$m/build.sh" "$PWD/work/discard-B"
python3 "$p/replay_discard.py" work/discard-{A,B}/discard --default work/discard-B/discard-default --result work/discard-B/markers >work/discard.log
cmp "$p/offline.log" work/discard.log
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b2b3f0 --stop-address=0x2b2b8de artifacts/node/115/hl-node
```

Use --write on replay_discard.py to regenerate bodies.bin and census.json.
