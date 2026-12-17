RE-012 node115: crash_height pending-record drain 0x5a8b130 (partial)
=====================================================================

Component: node-runtime (lane issue 3927). Target: Linux x86-64 node 115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Status: **partial**. The clean-room model reproduces 145 of 148 aligned instructions; there is no byte match
and no byte window is registered.

Target unit
-----------

FDE 0x5a8b130..0x5a8b3d9 (681 bytes). The same body is described, with the abci-side dataflow, in
RE-017-abci-context-result-115 ("drain"). That packet registers no window for it.

Observations (from the ELF; checked by verify.py):

- 0x93bcb4 holds the 12-byte literal crash_height; the drain stores its pointer and length 12 after a zero word
  into a 24-byte argument passed by reference to 0x4f0e990.
- The Location at 0x64b9468 passed in r8 to 0x4f0e990 has length 16, line 488, column 48 (its path pointer is a
  relative relocation; the 16-byte length fits node/src/node.rs).

Observations (from the disassembly, objdump/capstone):

- [self+0x5f8] is read and overwritten with 0x8000000000000000 before the neg/jo None test (Option::take with a
  capacity niche); the 0x58-byte payload is copied to the stack.
- 0x4f0e990(ctx+0x140, ctx+0x10, &key, ecx=0, &Location), ctx = [self+0x6a0] (an Arc pointer), returns the word
  kept in r14 and stored at record+0x80.
- record = 0x58-byte payload at +0, byte 2 at +0x58, the returned word at +0x80.
- Allocation of 0x80 bytes via a GOT call with only edi=0x80, handle_alloc_error(1, 0x80) on null, and frees as
  GOT(ptr, size, 0): this is the tikv-jemallocator sized-free shape.
- 0x4d6d740(&record, &&mut vec); on a non-null return the vector is freed and the 0x28-byte error box is dropped
  (tag 0: Box<str>, tag 1: io::Error via 0x5a4b8f0), giving an empty vector (cap 0, ptr 1).
- 0x595a6b0(self+0x580, height, &record), then the vector is freed if cap != 0, then 0x5a50880(&record).
- Landing pads: 0x5a50310 on the taken payload, 0x5a50880 on the record, and a final GOT call (no-unwind
  cleanup abort).

Inference (the model encodes it; 145/148 aligned instructions support it but do not prove it):

    if let Some(abci_block) = self.pending.take() {
        let height = self.ctx.read(Key::Static("crash_height"));            // node.rs:488:48, track_caller
        let record = AbciRecord { abci_block, resps: <variant with tag 2>, height };
        let _bytes = serde_json::to_vec(&record).unwrap_or_default();
        self.sink.write(height, &record);
    }

The field names abci_block, resps and height come from RE-017's reading of the serializer 0x4d6d740. Stand-ins
(not identified): the payload type, the resps enum, the read wrapper and its state type, and the sink type. They
only reproduce sizes, offsets and drop/unwind behaviour. Callees are modelled as opaque out-of-line functions.

Model and build
---------------

model/ is a cargo workspace: node (bin hl, src/node.rs with the drain at line 488) and ext (stubs). It uses rustc
1.95.0, opt-level 3, lto thin, codegen-units 1 (a tiny-model stand-in), overflow-checks, -Zshare-generics=no,
the tikv-jemallocator 0.6.0 global allocator, and serde / serde_json from the vendored copies under src/.
Shape requirements found during exploration. Only the build-setting rows are re-run in offline.log
(experiments.sh); the source-shape rows are exploration notes without a committed log:

- The drain and the generic read wrapper must be in the binary crate, so the calls are direct rather than via the GOT.
- The global allocator is jemalloc (sized free with flags 0).
- -Zshare-generics=no and codegen-units 1 (logged; numbers below).
- The serializer must be able to fail (otherwise LTO proves Ok and the error path disappears).
- drop_in_place::<io::Error> must have its address taken (otherwise argument promotion passes the value, not &e).
- The record must have drop glue that can unwind (Box<dyn Any> element), which yields the shared cleanup and the abort pad.
- The read goes through an inlined track_caller method (fixes the order of the add rdi,0x140 instruction).

Residual (records.json, 4 hunks, one cause)
-------------------------------------------

After the serializer call, the model loads the vector capacity ([rsp+8]) into r12 once, before the Ok/Err branch.
The target loads it separately on each path: rsi on the error path, r12 on the Ok path. Pre-codegen IR shows that
the model's load is already hoisted in the IR before instruction selection (exploration, not logged). In offline.log the
unwrap_or_default, to_string, ok().unwrap_or_default, unwrap_or(Vec::new()) and match spellings and rustc 1.94.1
leave exactly this result (145/148, 4 hunks); lto off and lto fat each give 145 aligned of 149 model instructions
(5 hunks); share-generics=yes gives 109 aligned (185 model instructions), and codegen-units 3 or 16 give 130 aligned (202). Unknown: which source
or crate-version difference keeps the loads apart in the target.

Reproduce
---------

    bash research/work-items/RE-012-node115-crash-height-drain/build.sh OUT
    python3 -B research/work-items/RE-012-node115-crash-height-drain/verify.py --model OUT/hl --check
    python3 -B research/work-items/RE-012-node115-crash-height-drain/verify.py --check
    bash research/work-items/RE-012-node115-crash-height-drain/experiments.sh OUT2
    python3 -m pytest -q tests/test_node_runtime_crash_height_drain_115.py

verify.py checks the target SHA-256, reads the ELF as data only, re-derives records.json from model.bin, and
requires 4 controls to be rejected: jo->jno, the tag immediate 2->3, the add immediate 0x140->0x148, and a flipped
model byte. The captured binary is never executed.
