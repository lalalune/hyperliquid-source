# RE-012 · connections.rs:571 tokio::spawn wrapper 0x5a64350 matches outside relocation fields

Component `node-runtime`, issue #3927. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Window `0x5a64350..0x5a645dd` (653 bytes, one complete `.eh_frame` FDE). The
captured ELF is read as data only. Nothing ran except our own rebuilt Rust.

## Result

[model/](model) is a clean-room model built by [build.sh](build.sh) with
rustc 1.95.0, tokio 1.53.1 from the repository vendor trees, release
profile with ThinLTO, overflow checks and `codegen-units = 3`.
[rebuild.py](rebuild.py) takes the wrapper from the post-LTO object file
(`-C save-temps`) with its relocations and compares it with the target
through `tools/byte_progress.compare`, the registry comparator:

| | bytes |
| --- | ---: |
| window | 653 |
| relocation fields (26 relocations) | 103 |
| non-relocation bytes | 550 |
| equal non-relocation bytes | 550 |
| raw equal bytes | 568 |

All 550 non-relocation bytes are equal ([comparison.json](comparison.json)).
The fields are PC32/PLT32/GOTPCREL displacements and one `R_X86_64_GOTTPOFF`
field (tokio `CONTEXT` thread-local). That field is accepted only through
the comparator's named `gottpoff-ie-le` rule: the object has
`mov r14, [rip + x@gottpoff]` and both linked binaries carry the linker's
`mov r14, imm32` rewrite. Only the TLS offset immediate differs
(`0xffffeed0` in the target, `0xffffff48` in the model), which depends on the
whole binary's TLS layout.

Operands bound in the target (rebuild.py fails if any one is missing or moves):

* four drop calls go to `0x5a3d8e0`, the drop glue of the spawned future
  (state byte at +0x49c; it is also called from 0x5a43d10, 0x5a47820,
  0x5a47bf0 and 0x5a99520);
* `multi_thread::Handle::bind_new_task` goes to `0x5aa6ca0` and
  `current_thread::Handle::spawn` to `0x5aa7320` (already registered by
  RE-002-node115-tokio-spawn-dispatch-link);
* the `Location` operand is `0x64b8678` = `node/src/connections.rs:571:5`
  (verify.py reads the record and resolves its file pointer through
  `.rela.dyn`).

Every other symbol resolves to one address at all of its uses.
[verify.py](verify.py) adds an instruction-level view of the linked model
(130/131 instructions aligned; the one hunk is the TLS immediate above) and
four negative controls (three target byte flips and one model byte flip
each change the result).

## Observations

* The function takes the future's captures as arguments (rdi = 0x98-byte
  value, rsi = 0xa0-byte value, edx = u32, rcx = 8-byte Arc), builds a
  0x4a0-byte future (captures at 0, 0x98, 0x138, 0x498, state byte 0x49c),
  inlines `tokio::spawn`, `spawn_inner`, `Task::Id::next`, the `CONTEXT`
  lazy TLS access and `scheduler::Handle::spawn`, calls the two scheduler
  dispatchers without the `#[track_caller]` location argument, and drops the
  `JoinHandle` through the inlined fast path (cmpxchg 0xcc -> 0x84).
* The panic Location for a destroyed runtime context is
  `node/src/connections.rs:571:5`.

## Inferences

* Source shape: `tokio::spawn(async move { ... });` at column 5 of
  connections.rs line 571, in a function taking (A, B, u32, Arc<_>).
* The model's capture types (`Peers`, `Conf`, `Peer`) and the async body
  are stand-ins. They reproduce the future's size, field offsets and an
  out-of-line drop glue, not the real types or the gossip logic.

## Unknowns and limits

* `codegen-units = 3` is a reproduction parameter for this small model: it
  places the wrapper with the spawn path and the dispatchers in one module
  so that ThinLTO keeps the dispatchers out of line, as in the target. The
  original crate's CGU partition is not known. [experiments.sh](experiments.sh)
  records the other settings (2, 4, 5, 6, 8, 16 units, no LTO, fat LTO); none
  of them reproduces the window. Overflow checks and an initial-exec TLS
  model do not change it.
* The real capture types, the future's poll function and its drop glue
  (0x5a3d8e0) are not compared here.
* The TLS offset value is not checked beyond the relaxation form.

## Files

[offline.log](offline.log) has every command and output behind these
numbers. `MANIFEST.sha256` pins the packet. Test:
`tests/test_node_runtime_gossip_spawn_wrapper_115.py`.
