# RE-009 #3923 · the line count watcher thread

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: which source gives the thread 0x2c7d950 and the check 0x1563bc0 that it repeats, and who
starts that thread? `RE-008-parent-mode-bytes-115` left the start site open.

## Result

Six complete FDE bodies, 1,239 bytes, are relocation-qualified with every relocation field bound.
All are new windows. Three are first-party code. The other three are std and alloc code and carry
a `dependency` tag. No gate changes.

| Role | #115 body | Bytes | Kind |
| --- | --- | ---: | --- |
| thread body | 0x2c7d950 | 505 | first-party |
| line count check | 0x1563bc0 | 336 | first-party, `base/src/u.rs` |
| `read_file_to_string` | 0x1502320 | 252 | first-party, base crate |
| call inside `spawn_unchecked` | 0x2d47e30 | 83 | std |
| last drop of the shared path | 0x5a8bd70 | 57 | alloc |
| short backtrace frame | 0x2c7bb80 | 6 | std |

## Source

```rust
thread::spawn(move || loop {              // path: Arc<parking_lot::Mutex<String>>
    thread::sleep(Duration::from_secs(60));
    let path = path.lock().clone();
    check_lines(&path);
});

fn check_lines(path: &str) {
    LazyLock::force(&ARGUMENTS);
    let Ok(_) = file_n_lines(path) else { return };
    match read_file_to_string(&fmt::format(format_args!("{path}.tolerance"))) {
        Ok(text) => { let _ = text.trim(); }
        Err(_) => {}
    }
}
```

- The thread sleeps first, so the first check comes after 60 seconds. It holds the lock only for
  the copy. Holding it during the check is rejected as a control.
- A failed count ends the check. The tolerance text is trimmed and then dropped. The count, the
  text and both errors have no effect in this body.
- `read_file_to_string` trims both ends and copies the result.

## Who starts the thread

0x2d47710 does. `RE-009-node115-abci-state-decode-thread` matched it as the spawn of a thread that
never returns. Its vtable 0x64512c0 names the entry point 0x2dd5f80, and direct calls lead from
there to 0x2cf8ef0, 0x2d47e30, 0x2c7bb80 and 0x2c7d950. The pollers 0x2aeaef0 and 0x2cb6500 call
0x2d47710. This answers the open question of `RE-008-parent-mode-bytes-115`.

## Earlier work

`RE-001-node115-foundation-file-read` and `RE-008-parent-mode-bytes-115` read these semantics from
the disassembly. This packet confirms them by compilation and adds the types, the lock and the
start site.

## Inferences and unknowns

- The bodies do not fix one spelling. `check_lines` compiles to the same bytes with and without an
  unused `parse::<u64>()` after the trim, so nothing is claimed about a number.
- #115 calls the two helpers at `base/src/u.rs:388:11` and `391:29`. The probe has another file name
  and other lines. These two location constants are bound, but not equal, and
  [compiled.json](compiled.json) marks them with `constant_equal: false`.
- The counter 0x1500e50 (1,083 bytes) and the lazy initializer 0x1568de0 (2,364 bytes) are opaque
  stand-ins. They are bound by address only and not matched.
- The error closure 0x1502420 is already registered. The probe's closure has the same size and
  another argument form, so that call has `callee_body_equal: false`.
- The reader needs a second build in which `joined` and the reader share a unit. `joined`, `trims`,
  `two` and [up.rs](probe/up.rs) are not #115 code. All names except `read_file_to_string` are
  placeholders or come from earlier packets.
- LSDA and unwind metadata are not compared.

## Evidence

- Change types: non-ui
- Proof of change: six bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_line_count_watch_115.py](../../../tests/test_abci_line_count_watch_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0. No captured code was run.
- Controls, all rejected: another interval, path locked during the check, tolerance read after a
  failed count, tolerance not trimmed, and text trimmed at the end only.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-line-count-watch/record.py --out work/line-count-watch
python3 -B -m unittest tests/test_abci_line_count_watch_115.py
(cd research/work-items/RE-009-node115-abci-line-count-watch && sha256sum -c MANIFEST.sha256)
```
