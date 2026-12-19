# RE-002 node 115: drop-slot leaves (empty drop glue and fmt::Write adapter thunks)

Status: **5 windows, 21 bytes, relocation-qualified** (bytes equal outside the one jmp rel32 in each thunk). Dependency rust-core.

## Observed (offline.log)
- 0x2aa96a0, 0x2df19b0, 0x2df6930: one-byte ret functions, each covered by its own .eh_frame FDE and held by an
  R_X86_64_RELATIVE vtable drop slot (sizes 16, 16 and 2).
- 0x4750a00: mov rdi,[rdi+8]; jmp 0x4750a10. Its four vtables (0x6495478, 0x64954c0, 0x64954f0, 0x6495520) have
  std::io::default_write_fmt::Adapter<T> write_str as first method. 0x4750a10 is the registered
  drop_in_place::<Result<(), io::Error>> window.
- 0x2ecaee0: mov rdi,[rdi+0x10]; jmp 0x2ecaef0 (registered drop_in_place::<Option<io::Error>>), drop slot of a
  24-byte vtable whose first method is 0x2ecae00 (transport window).

## Rebuilt
build.sh compiles leaves.rs with rustc 1.95.0 (opt-level 3, one codegen unit, PIC, --emit=obj).
- An empty impl Drop gives a one-byte ret drop_in_place; a type with no drop glue gets a null slot instead
  (checked while preparing the packet), so these three slots belong to types with an empty Drop impl (or glue that
  optimizes to nothing). The concrete types are **unknown**; labels give only size and vtable.
- A copy of std's Adapter { inner: &mut T, error: io::Result<()> } and a 24-byte variant with the error at +16
  give the two 9-byte thunks, provided the Result<(), io::Error> drop stays out of line (three extra
  inline(never) users in leaves.rs) and the writer never drops an io::Error directly.

## Selection rules (leaves.py)
Exact FDE extent; equal bytes outside the rel32; a RELATIVE vtable slot with a plausible size and alignment; for a
thunk, a jmp onto a registered window whose label names an io::Error drop. Component comes from the window of the
vtable's first method (foundation for four, transport for 0x2ecaee0).

## Unknowns
- The types behind the three ret slots and the 24-byte adapter at 0x2ecaee0.

## Reproduce
    bash research/work-items/RE-002-node115-core-drop-slot-leaves/build.sh work/core-drop-slot-leaves
    python3 research/work-items/RE-002-node115-core-drop-slot-leaves/leaves.py build work/core-drop-slot-leaves/leaves.o
    python3 research/work-items/RE-002-node115-core-drop-slot-leaves/leaves.py verify
