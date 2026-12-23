# RE-001 · rust-core part 6: drop of the EVM route writer slot (0x3d09a90)

Linux x86-64 node 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
addresses are ELF virtual addresses, ends exclusive. Issue 11390.

## Result

One complete node 115 FDE, [0x3d09a90, 0x3d09c02), 370 bytes, is relocation-qualified against the rustc 1.95.0
post-ThinLTO function `core::ptr::drop_in_place::<evm::routes::Slot>` built by `build.sh`: 289 bytes raw-equal, every
byte outside its 21 relocation fields equal, and every operand reaches a consistent node 115 target (`census.py`,
`offline.log`). Registered in `research/byte-windows/rust-core-p06-route-writer-slot-drop.json` as storage / rust-core
(compiler drop glue), as are its sibling route releases 0x3cef1c0 and 0x3d0ef60.

## Observations (from node 115)

* The function is the "Unfinished EVM" writer release of
  [RE-009-node115-route-writer-release](../RE-009-node115-route-writer-release/README.md). It starts with
  `cmp qword [rdi], 0; js` (return when the leading word is negative) and then equals, instruction for instruction,
  the registered `Writer` drop at 0x38f9130 (RE-012-node115-node-runtime-rejection-task) with that drop inlined.
* An `Option<Writer>` tests the leading word for `i64::MIN` only (`xor eax, eax; cmp rax, [rdi]; jo`), and an
  `Option<Option<Writer>>` tests `< i64::MIN + 2`. Enums with the writer and two, three or five empty forms all
  produce the sign test of node 115 (scratch builds, not committed; see Limits).

## Source and limits

* `probe/base` is the writer crate of RE-012-node115-node-runtime-rejection-task, unchanged. `probe/evm` adds the slot:
  `enum Slot { Open(Writer), Off, Pending }`. The names and the number of empty forms (two or more) are ours; only
  "at least two empty forms that share the writer niche" follows from the code.
* `evm::buffers::buffer_drops` and the 16 codegen units of `evm` are build devices: they keep
  `<BufWriter<File> as Drop>::drop` out of line and global, as node 115 calls it (0x41d42a0). With one unit it is
  inlined into the slot drop (scratch build, not committed). They make no claim about the node.
* Unwind tables and the callers of the slot are not compared. No gate is requested.

## Reproduce

    research/work-items/RE-001-node115-rust-core-p06-route-writer-option-drop/build.sh $TMPDIR/rwb
    python3 research/work-items/RE-001-node115-rust-core-p06-route-writer-option-drop/census.py --verify --rebuild $TMPDIR/rwb/release/deps
