RE-001 #115: checkpoint removal guarded by is_dir (0x1502770)
=============================================================

Issue #3906, lane foundation-p01. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The captured node was only read, never executed.

Result
------

**1 new window, 85 bytes (0x1502770..0x15027c5). The compiled function has the FDE's length and every byte outside the
3 relocation fields is equal (73 bytes; 74 raw-equal bytes).** The repository matcher names both callees: `is_dir` at
0x1500a60 (GOT call, another crate) and `sleep_retry::<(), remove_dir::{closure#0}>` at 0x1561530 (direct call).

    fn remove_dir(path: &str) -> Result<()> {            // inlined
        sleep_retry(|| Ok(fs::remove_dir_all(path)?), "remove_dir", None)
    }
    pub fn remove_dir_if_dir(path: &str) {
        if is_dir(path) {
            let _ = remove_dir(path);
        }
    }

The harness is a copy of RE-009-node115-checkpoint-retries (its `sleep_retry`, `ensure`, `copy_file`, `time.rs`), with
chrono pinned to 0.4.38 (0.4.45 is not in the offline registry; 0.4.38 is the release the shared findings list for
#115), the `black_box` wrapper removed from `remove_dir`, and two callers of `remove_dir`: `remove_dir_if_dir` and
`prune::prune` in another module.

Observations
------------

- `sleep_retry` is called with the closure environment in rdi (a pointer to the spilled `&str`), the name
  `remove_dir` (10 bytes at 0x4659e8) and `None` (rcx = 0). The result is an anyhow error pointer; a non-null error is
  dropped through the first word of its vtable (`jmp` to the object drop), so the error is ignored.
- #115 reaches 0x1502770 only through GOT slot 0x64e0a08, from 0x5a66121 inside node-runtime 0x5a64aa0. The owner
  table (RE-001-node115-function-owners) has no owner for it (unknown). Its callees 0x1561530 and 0x1500a60 and its
  neighbour 0x15026e0 are foundation windows, so it is registered under foundation.
- 0x1561530 itself is already registered (node115-fp-storage-retries-1561530); not credited here. This build gives it
  1,080 bytes with every byte outside relocations equal, but the strict matcher rejects one field: a std panic location
  (library/std/src/sys/thread/unix.rs:581:17). `is_dir` in this harness is 91 bytes against 291 in #115; it is a
  callee and not claimed.

Negative results (offline.log)
------------------------------

- With one caller of `remove_dir` (`--features single`), LLVM specialises `sleep_retry` for the constant name and
  `None`, and `remove_dir_if_dir` becomes 59 bytes (46 differ outside relocations).
- With one codegen unit both callers share a module and the same specialisation happens: 59 bytes. The #115 shape
  needs the callers of `sleep_retry` in different units (here 16 units).

Unknowns
--------

- Real names. The second caller in #115 is 0x1698c5e (storage); the harness's `prune::prune` only stands in for it.

Reproduce
---------

    research/work-items/RE-001-node115-foundation-remove-dir-if-dir/build.sh BUILD/rd16 16
    research/work-items/RE-001-node115-foundation-remove-dir-if-dir/build.sh BUILD/rd1 1
    research/work-items/RE-001-node115-foundation-remove-dir-if-dir/build.sh BUILD/rdc 16 single
    python3 research/work-items/RE-001-node115-foundation-remove-dir-if-dir/replay.py BUILD/rd16
    python3 research/work-items/RE-001-node115-foundation-remove-dir-if-dir/replay.py --control BUILD/rdc BUILD/rd1
    python3 research/work-items/RE-001-node115-foundation-remove-dir-if-dir/replay.py
    python3 research/work-items/RE-001-node115-foundation-remove-dir-if-dir/register.py

tests/test_foundation_remove_dir_if_dir_115.py rechecks the retained body against #115 without a build.
