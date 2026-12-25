# RE-001 3906: by-value drop of a counted task, node 115 0x15dbd20, matches compiled source

- Target: Linux x86-64 node 115, artifacts/node/115/hl-node, SHA-256
  a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis and offline compilation only.
- Result: the 167-byte FDE 0x15dbd20..0x15dbdc7 is equal to the compiled discard(_task: Task) outside the compiler
  relocation fields (1 window, 167 B, 145 B raw-equal, 5 of 5 negative controls rejected; offline.log). The types are
  layout stand-ins. Owner: unknown in owners.tsv (its callers have different owners); registered under foundation,
  next to the task-launch code of RE-001-node115-foundation-scheduled. No gate changes.

## Observations (node 115, offline.log)

- Direct callers 0x15e357f and 0x15e5b2f (callers.py), inside the two tokio 1.44.2 task::raw::dealloc bodies
  0x15e3550 and 0x15e5b00; owners.tsv also lists a tail jump from 0x15dc990.
- rdi points to 24 bytes: a Box<dyn ...> (data, vtable) at +0 and an Arc at +0x10. The function first loads the
  Arc pointer, reads the pointer at Arc+0x30 (data+0x20) and does lock inc on its +0x50, then drops the box (vtable
  drop, then _rjem_sdallocx with the alignment flags computed inline), then decrements the Arc strong count and
  tail-jumps through GOT slot 0x64dfe10 to the drop_slow at 0x15c33c0.
- The Arc pointer is loaded once and kept in r13 across the vtable call, so the argument is a noalias pointer: a
  by-value argument, not a drop_in_place parameter (which reloads it after the call).
- Landing pad: if the box drop unwinds, the box memory is released by 0x15e7680 (Box<T> as Drop, registered) and
  the Arc is dropped; panic_in_cleanup guards the pad.

## Source (harness/, up/)

- Task { future: Pin<Box<dyn Future<Output = ()> + Send>>, shared: Arc<Shared> } with a Drop impl that does
  self.shared.counters.dropped.fetch_add(1, Relaxed), and fn discard(_task: Task) {} taking it by value. Shared and
  Counters (up/src/lib.rs) only place the pointer at data+0x20 and the counter at +0x50; the names are ours.
- up/ is built with -Zshare-generics=yes through harness/share-generics.sh (RUSTC_WRAPPER set by rebuild.py,
  RUSTC_BOOTSTRAP for that crate only). This is a build device: it makes the harness reuse the upstream
  Arc<Shared>::drop_slow and reach it through the GOT, as node 115 does. It is not a claim about the node build.
- Built with the RE-012 state-encoders engine: rustc 1.95.0, ThinLTO, 16 codegen units, prefixed jemalloc,
  offline and locked. A second fresh build reproduces records.json and bodies.bin (offline.log).

## Exploration that did not match (no numbers recorded)

- drop_in_place::<Task> reached through other callers (a by-value drop, an Option<Task> slot, a Vec<Task>): the Arc
  pointer is reloaded after the vtable call.
- Dropping the fields inside Drop::drop through ManuallyDrop: no reload, but the unwind pad no longer drops the Arc.
- fn discard(task: Task) { drop(task) }: an extra 16-byte move of the box into a local.
- Without the share-generics device the two drop_slow sites are direct calls (5-byte instead of 6-byte encodings).

## Unknowns

- What the node type is (a spawned future with a shared handle and a drop counter), which function takes it by
  value, and what the counter means. The drop_slow callee is 127 B in the node and 30 B in the stand-in (offline.log).

## Reproduce

    python3 -B research/work-items/RE-001-node115-foundation-counted-task-drop/rebuild.py
    python3 -B research/work-items/RE-001-node115-foundation-counted-task-drop/rebuild.py --build NEW_DIR
    python3 -B -m unittest tests/test_foundation_counted_task_drop_115.py
