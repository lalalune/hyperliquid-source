# RE-012: What source gives the node #115 time-lock directory function?

- Component: `node-runtime`, issue #3927
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation, with the inferences listed under Limits
- Addresses are ELF VAs. Static analysis and compilation only; the captured
  binary is never executed and the probe is never run.

## Answer

[probe/](probe) reproduces `0x5a69c10`, 583 bytes, from
`node/src/visor_time_lock.rs`. All 491 code bytes outside its relocation fields
equal the target. 504 bytes are equal before linking, so the window is
relocation-qualified, not raw-equal.

```rust
fn directory(visor: Visor) -> String {
    let dir = format!("{}/hyperliquid_data/{}", CONFIG.home, visor.directory_name());
    if let Err(err) = ensure_dirs(&dir) {
        report!(&visor, "could not create directory {dir}: {err}");   // 146:9
    }
    dir
}
```

- Tag 0 selects `visor_time_lock`, any other tag `publisher_visor_time_lock`.
- `ensure_dirs` returns early for an existing directory. Otherwise it creates
  all parents with mode 0o777 before the process umask.
- A failure is only reported. The caller gets the path either way.
- The report prints message and target through a wrapper that stops after
  10,000 bytes and appends `[...]`. The probe also reproduces both wrappers,
  `0x582a220` and `0x582a0a0`, which are already registered.

The [earlier packet](../RE-001-node115-time-lock-files/README.md) recorded this
function as context and left directory creation and reporting open.

## Build shape

The function must be private to its module. LLVM then gives it a local calling
convention and drops the return of the output pointer in `rax`. As a `pub`
function it is three bytes longer. This adds to the rules in the
[disable worker](../RE-012-node115-node-disabler-launch/README.md) and
[checkpoint worker](../RE-012-node115-node-checkpoint-worker/README.md) packets.

## Checks

[rebuild.py](rebuild.py) uses the checks of the checkpoint worker packet. The
function must equal one complete FDE, and all 23 relocation fields must lead to
the expected literal, Location, static or function. The compiled report has the
target's column, 9, without being told to.

Controls: each of 491 code bytes changed alone is rejected, and tests redirect
the static, literals, calls and Location. Two builds in different directories
agree.

## Limits

- `is_dir`, the report function and the configuration initializer are stand-ins.
  Of the configuration, only the string at +0x18 and the 0x50-byte size are used.
- The report takes 24 bytes of options, all zero here. Their meaning is unknown.
- Names other than `ensure_dirs`, `HlVisor` and `PublisherVisor` are ours.
- Unwind tables are not compared. No gate is requested.

## Reproduce

The build needs rustc 1.95.0 and the crates in `probe/Cargo.lock`.

```sh
p=research/work-items/RE-012-node115-node-time-lock-directory
bash "$p/build.sh" work/time-lock-directory
python3 -B "$p/rebuild.py" --objects work/time-lock-directory --check
python3 -B -m unittest -v tests.test_node_runtime_node_time_lock_directory_115
```

Next question: what source gives the caller `0x5a69e60`, 2,005 bytes? Static
reading shows that it starts one alerter thread per visor. The file
`hyperliquid_data/spawn_visor_time_lock_alerter` holds a bool that overrides the
default, which is chain tag 3 with a signer tag other than 2. Each alerter starts
from the last `.json` number in this directory and the number in `active`, or
from zero with a report. The closest of 166 variants is 2,013 bytes, so
nothing is claimed for it. Its report columns show a separate function per visor.
