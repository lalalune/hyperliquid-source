# RE-012: What source gives the node #115 visor-state save thread?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

`0x5a39630` is the `call_once` entry of a boxed `FnOnce` closure. The startup code
spawns it under the name `node save visor_abci_state` (`0x93b0b6`, 26 bytes)
through the helper at `0x15d63c0`, with closure vtable `0x64b8b18`: drop `0x5a5a230`,
size 8, alignment 8, entry `0x5a39630`. [probe/](probe) reproduces both functions.
Every code byte outside their relocation fields equals the target.

| Function | Address | Bytes | Equal outside fields | Equal FDEs | Credit |
| --- | --- | ---: | ---: | ---: | --- |
| Save thread, `node.rs:914:42` | `0x5a39630` | 524 | 424/424 | 1 | node-runtime |
| Closure drop (Arc release) | `0x5a5a230` | 16 | 12/12 | 9 | already registered |

That is 540 bytes, of which 524 are first-party node-runtime. They are
relocation-qualified, not raw-equal: 454 bytes are equal before linking. The
16-byte release has the same bytes as eight other FDEs. The vtable, not the
bytes, ties it to this closure. It was already registered as foundation masked
twin `node115-upper-twin-5a5a230` (RE-001-node115-upper-twins-2), so this
packet compares it but does not register it again.

[RE-001-node115-visor-state-publish-loop](../RE-001-node115-visor-state-publish-loop/README.md),
[RE-008-visor-abci-states-log-115](../RE-008-visor-abci-states-log-115/README.md) and
[RE-008-hyperliquid-data-files-115](../RE-008-hyperliquid-data-files-115/README.md)
traced this loop and named its callees without building it. This packet
confirms their order and adds the build shape.

## Recovered source

```rust
base::spawn_named("node save visor_abci_state", Box::new(move || {
    let mut liner = DailyLiner::new("visor_abci_states").into_hourly();
    loop {
        let state = runner.get_visor_state("get_visor_state");
        write_data(&"visor_abci_state", &state);   // node.rs:914:42
        write_line(&mut liner, &state);
        thread::sleep(Duration::from_secs(5));
    }
}));

#[track_caller]
fn write_data<T>(name: &&str, item: &T) {   // standalone copy at 0x5942b40
    let path = data_path(name);
    write(item, &path).unwrap();
}
```

- The closure owns one `Arc`. `get_visor_state` receives its data at +0x10.
- The first state is read at once. Each pass writes the data file, then the
  hourly line, then sleeps five seconds (`std::thread::sleep`, inlined, with
  `clock_nanosleep` and the EINTR retry of the standard library).
- `write_data` is `#[track_caller]`, so the data writer `0x50de010` and the unwrap
  both receive the caller Location `node/src/node.rs:914:42`.
- `write_line` returns a 12-byte value through a hidden pointer. The caller
  passes the dead path buffer for it and ignores the value.

## Build shape

The probe uses the workspace layout of the
[checkpoint worker packet](../RE-012-node115-node-checkpoint-worker/README.md)
(`base`, `node`, `hl`; ThinLTO; overflow checks). Four more choices were needed.
[controls.py](controls.py) undoes each one alone; each undo changes the worker
(results in [offline.log](offline.log)).

1. `write_data` and its callees are private to `node`. A `pub` generic wrapper makes
   rustc export them, and `data_path` and `write` are then called through the GOT.
2. Dropping the shared state may unwind. If LLVM can prove `drop_slow` does not
   unwind, the cleanup that only releases the Arc moves to the end and the
   terminate range around `drop_slow` disappears.
3. `drop_in_place` of the liner has another caller. With one caller LLVM inlines
   it and the worker grows to 788 bytes.
4. The liner is 0xb0 bytes. At 0xb8 the frame grows.

`DailyLiner::new` and `into_hourly` are non-generic functions of another crate
(GOT calls). `get_visor_state`, `data_path`, `write`, `write_line` and the liner drop
are direct calls.

## Checks

[rebuild.py](rebuild.py) requires each function to equal a complete FDE, then
resolves all 26 relocation fields in the target:

- The literals `visor_abci_states`, `get_visor_state` and the unwrap message are
  equal. The `&&str` static `0x64b7f70` holds `visor_abci_state`, length 16.
- Both node Locations have the same file. Line and column differ (probe 50:13,
  target 914:42) and are recorded. The standard library Location
  `library/std/src/sys/thread/unix.rs:581:17` is equal.
- Calls reach `0x1546700`, `0x1546000`, `0x5648400`, `0x5942870`, `0x50de010`,
  `0x4e3fe00`, `0x5a4d200` and `drop_slow` `0x5a8c9f0`, as the packets above name
  them, and the registered `sdallocx`, `unwrap_failed`, `assert_failed` and
  `panic_in_cleanup` bodies. `clock_nanosleep` is the dynamic symbol of that name.
- Within a function one operand has one target and no two operands share one.
- The spawn name, the closure vtable and its size and alignment are checked.

Controls: each of the 436 compared code bytes changed alone is rejected. Tests
redirect calls, literals, the Location and the `drop_slow` slots, change the sleep
to 10 s, and move the vtable drop. Two builds in different directories give the
same `compiled.json`.

## Reproduce

```sh
bash research/work-items/RE-012-node115-visor-state-save-thread/build.sh work/vst
python3 research/work-items/RE-012-node115-visor-state-save-thread/rebuild.py --objects work/vst --check
python3 research/work-items/RE-012-node115-visor-state-save-thread/controls.py work/vst-controls
python3 -m unittest -v tests/test_node_runtime_visor_state_save_thread_115.py
```

This needs rustc and cargo 1.95.0 and the crates in `Cargo.lock` offline. The lock
pins cc 1.13.0 (a build dependency of tikv-jemalloc-sys), which is the version
in the local cargo cache; the checkpoint probe lock names 1.14.0.

## Limits

- The stubs model signatures, call boundaries and possible unwinding only.
  Callee bodies, the liner fields and the shared state type are not recovered.
  The names `DailyLiner`, `Runner`, `write_data` and `data_path` are labels.
- The liner drop `0x5a4d200` (360 bytes), `drop_slow` `0x5a8c9f0` and the spawn
  helper `0x15d63c0` are not compared here.
- Credit is one new window, `0x5a39630` (524 bytes). `0x5a5a230` was already
  registered. No gate changes.
