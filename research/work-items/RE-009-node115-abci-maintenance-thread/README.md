# RE-009 #3923 · the detached hub maintenance thread

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: what do the owned functions 0x2d25620, 0x5a07ec0 and 0x5a08720 start in the
background, and when?

## Result

12 complete FDE bodies, 9,237 bytes, are relocation-qualified with every relocation field
bound. Ten are new windows (8,985 bytes). **All are std and core code that one
`std::thread::spawn` call instantiates. They carry a `dependency` tag, and none counts as
first-party abci.** No gate changes.

| Role | #115 bodies | Bytes | Outside relocations |
| --- | --- | ---: | --- |
| `spawn_unchecked` | 0x2d46820 0x56141f0 0x56150d0 | 3 x 1,894 | 1722/1722 |
| drop of the thread result | 0x2e05b40 0x15c0400 0x56438e0 | 3 x 614 | 530/530 |
| thread entry point | 0x2dd4f10 0x561f970 0x5620120 | 3 x 445 | 389/389 |
| drop of the closure | 0x2deff30 0x2df41c0 0x562de30 | 3 x 126 | 98/98 |

0x2deff30 and 0x2df41c0 already have windows (`node115-i3929-hse-*`) and are not registered
again. This packet binds their calls.

## Observations

- The closure captures an `Arc` and one flag, 16 bytes. The `Arc` drop (0x457c3f0) frees a
  string at +0x10 and calls the drop of the native hub database map (0x392e540) at +0x28.
- The entry point runs the spawn hooks (0x4d99160), then the maintenance dispatch 0x4d98c40 with
  the handle and the flag. The dispatch was matched in an earlier packet.
- The vtables 0x6451280, 0x64aa788 and 0x64aa7c8 tie each spawn to its closure drop and its
  entry point. Size 0x38 and alignment 8 are equal.
- The thread has no name and the default stack size. The caller detaches it with
  `pthread_detach` and does not wait for it.

## Read from the disassembly, not matched

- The three callers compare the current UTC date with a kept date, then the current and the kept
  `hour / 3`. If both are equal, no thread starts. Otherwise they start the thread and store the
  new time. So the thread starts at most once per three-hour block. In 0x2d25620 the kept time is at
  +0x460.
- The flag comes from the byte at +0x46d of the same object in 0x2d25620.

## Inferences and unknowns

- The names `start`, `maintain` and `Shared` are placeholders. The meaning of the flag is unknown.
- The other functions in [engine.rs](probe/engine.rs) are not #115 code. Two of the bodies depend
  on what else is compiled in the same unit. #115 has another user of `Option<String>` and a trait
  object of `io::Error` there. The exact users are unknown, and other sets may work as well.
- `callee_body_equal` is false for 0x22f30d0, 0x57d0b70 and 0x56266a0. The compiled copies of these
  two std functions differ, so the calls are bound by symbol only.
- The local panic count is at thread offset -1120 in all twelve bodies. LSDA and unwind metadata
  are not compared.

## Windows without credit

0x2e05b40, 0x56141f0, 0x56150d0, 0x56438e0 (5,016 bytes) no longer have a registry window. Each body equals a registered one outside the
relocation fields, but its calls reach other copies of the callees. One source body takes credit for
one set of destinations only (see `RE-001-node115-shared-source-rule-h-census`). The comparison
above stays valid.

## Evidence

- Change types: non-ui
- Proof of change: ten bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_maintenance_thread_115.py](../../../tests/test_abci_maintenance_thread_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: flag not captured, a thread that returns a number, no other user of an
  optional string, and no trait object of an I/O error.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-maintenance-thread/record.py --out work/maint-thread
python3 -B -m unittest tests/test_abci_maintenance_thread_115.py
(cd research/work-items/RE-009-node115-abci-maintenance-thread && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
