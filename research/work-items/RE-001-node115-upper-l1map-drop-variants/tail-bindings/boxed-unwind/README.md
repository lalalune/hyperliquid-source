# RE-001 #3906 · Who frees the box when the destructor unwinds?

Foundation / rust-alloc, Linux x86-64 node 115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Six complete 62-byte FDEs remain in this instruction family on dfabc3a62.
The scan compared the common prefix through the E8 opcode and ranges
[17,31), [43,50), [54,58) for all 62-byte text FDEs. Of 38 hits, 32
already had coverage. The six gaps divide into two allocation sizes.

## Two exits from one drop

Rust 1.95.0 ThinLTO emits both paths from dropping a Box whose payload
has an out-of-line, potentially unwinding destructor. The opaque Rust
callee in probe.rs keeps that effect visible. Payload sizes and alignment
are target-informed layout choices. The probe does not recover payload
types, implement the five distinct inner destructors or assign an owner
to the surrounding application code.

| FDE start | Bytes freed | Inner call | Reference |
| --- | ---: | --- | --- |
| 0x14cb6b0 | 64 | 0x14c5450 | table slot 0x63fa378 |
| 0x14cb810 | 64 | 0x14c55a0 | table slot 0x63fa2b8 |
| 0x29e5210 | 584 | 0x29ee570 | calls 0x2a56a57 and 0x2a56a95 |
| 0x29f2690 | 584 | 0x29ee570 | calls 0x2a56a6d and 0x2a56a83 |
| 0x2a01970 | 64 | 0x29f12b0 | table slot 0x6444cd8 |
| 0x4ecdd30 | 64 | 0x4e52060 | table slot 0x649e568 |

Each .data.rel.ro slot has a RELATIVE relocation. The next pointer
selects an accessor starting with LEA RAX,[RDI+56]. The four direct
calls in 0x2a56420 preserve RAX in RBX and pass R12 in RDI. Despite
different references both larger wrappers invoke the same inner FDE.

The compiler and target exception tables agree byte for byte. The first
entry covers the five-byte call at +7 and selects cleanup +35 with action
zero. The second entry covers [12,62) with no landing pad. Normal return
restores the frame and jumps through the allocator slot at +29. Cleanup
saves the exception from RAX to R14, frees exactly the same size via
the call at +48, and passes R14 to the PLT call at +57. Both allocator
edges resolve to 0x64df4a0 (RELATIVE addend 0x635de30). The PLT stub at
0x63f0a50 jumps through 0x64ee178, whose JUMP_SLOT names _Unwind_Resume.
With panic=abort the compiler emits 26 bytes per wrapper and drops the
second free and resume edge.

## Replay

From the repository root with the pinned node, FDE index, Capstone
5.0.7 and Rust 1.95.0 including x86_64-unknown-linux-gnu installed:

```sh
p=research/work-items/RE-001-node115-upper-l1map-drop-variants/tail-bindings/boxed-unwind
python3 "$p/verify.py" | cmp - "$p/offline.log"
python3 -m unittest discover -s tests -p test_foundation_boxed_unwind_115.py
python3 tools/byte_window_overlaps.py
tmp=$(mktemp -d)
rustc +1.95.0 --edition=2021 --test -O "$p/probe.rs" -o "$tmp/test"
"$tmp/test"
```

The native test uses only synthetic inputs and a local destructor to
check propagation and one invocation per object. Captured code never
runs. The archive holds two unplaced compiler sections. All 276 non-field
bytes match. Of 372 bytes, 278 match raw including two coincident zeros
inside displacements at 0x29e5210. Each single-position bit flip fails
comparison or independent destination validation. Only the six text
windows count. No LSDA bytes, inner callees or release gates are claimed.
