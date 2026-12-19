# RE-002 node 115: <&T as fmt::Debug>::fmt forwarding thunks

Status: **16 windows, 146 bytes, relocation-qualified** (bytes equal outside the jmp rel32). Dependency rust-core.

## Observed (offline.log)
- A census of every .eh_frame FDE of 8 or 11 bytes found 27 functions of the two shapes
  mov rdi,[rdi]; jmp rel32 (8 B) and mov rax,[rdi]; mov rdi,[rax]; jmp rel32 (11 B); 10 were already registered,
  17 were not; 0x29b0270 was registered meanwhile by fp-node-runtime (anyhow Display ref) and is left out, so refs.py
  CANDIDATES lists 16. Every jmp lands on the start of a registered fmt window
  (array Debug, h2 Frame Debug, ruint Debug, anyhow fmt, Range Debug).
- 11 are the first method of a size-8, align-8 vtable with a null drop slot (dyn Debug for a reference);
  0x2cd3e50 is the first method of a size-8 vtable with a relocated drop slot; 4 are not held by a vtable (reached by direct calls or jumps).

## Rebuilt
build.sh compiles reffmt.rs with rustc 1.95.0 (opt-level 3, one codegen unit, PIC, --emit=obj). A debug_tuple field
of type &[u8; 32] gives the 8-byte <&T as Debug>::fmt, one of type &&[u8; 32] the 11-byte <&&T as Debug>::fmt
(the inner &T fmt is folded into one function). The element types behind each node thunk are taken from the target
window labels only; the stand-in [u8; 32] is not the node type.

## Selection rules (refs.py)
Exact FDE extent; equal bytes outside the rel32; the jmp lands on the start of a registered window whose label names a
fmt function. The vtables holding each thunk are recorded. Component comes from the target window.

## Reproduce
    bash research/work-items/RE-002-node115-core-ref-fmt-forward/build.sh work/core-ref-fmt-forward
    python3 research/work-items/RE-002-node115-core-ref-fmt-forward/refs.py build work/core-ref-fmt-forward/reffmt.o
    python3 research/work-items/RE-002-node115-core-ref-fmt-forward/refs.py verify
