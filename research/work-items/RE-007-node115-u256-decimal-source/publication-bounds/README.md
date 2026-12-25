# RE-004 #3908 assets | Dated insertion bounds and panic data

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 098867a48bfa57b667068bc478dafc6abb3540e8. Non-UI.
Independent MIT probe of src/node115-u256-decimal-scale/src/lib.rs and
installed Rust 1.95.0 alloc/core under their existing licenses.
No dependency or Cargo.lock changes.

## Proof of change

[Growth](../publication-growth/README.md) left a 227 vs 261 byte
insert_mut. The compiler section called by Publications::publish has
one wrap_copy relocation at +84 hex. Each node FDE has two direct calls
(+71, +a2) to its own wrapped copy. The compiler passes the deque at
the common call while the node loads the buffer and passes capacity
separately. This localizes a code generation difference. A separate
exploratory cross-crate ThinLTO executable also gave 227 bytes and a
380-byte finish_grow. Neither experiment establishes original flags.

Both target entries load length from +18 hex and branch unsigned above
at +f to +ec, before growth. Follow the three compiler relocations of
the entire terminal block at +ca in the rlib. Addresses below are ELF
VAs in hex. [Offline log](offline.log) includes file offsets, complete
FDEs, objects, hashes, raw data and RELATIVE bindings.

| Insert | Error block | Message | Location | Raw | Placed |
| --- | --- | --- | --- | --- | --- |
| 24bba70 | 24bbb5c | 5ef172 | 6431578 | 13/25 | 25/25 |
| 57ee350 | 57ee43c | 9364bb | 64b0cf0 | 15/25 | 25/25 |

Both reference the 19-byte index error (esi = 39). Each 24-byte
Location has a zero file pointer on disk, length 94, line 2431 and
column 9. Its RELATIVE addend points to the same 95-byte NUL-terminated
sysroot path at 44f0e9. All 181 distinct file bytes agree with compiler
objects including the terminator. Swapping equal-content Location
destinations fails on both edges. PC32 and GOTPCREL use destination
or slot minus four minus field VA. No masks.

The panic_fmt symbol from the actual insert relocation selects the
installed libcore member. Both calls use 64df6b8 → 1680e80. This whole
44-byte FDE matches 40 raw and 44 placed bytes with one GOTPCREL to
64e1f30 → 5c826c0 (rust_begin_unwind). All 94 individual byte toggles
across the two blocks and panic_fmt rejected.

## Reproduce and limitations

Repo root, Linux x86-64, Python 3.12, pyelftools 0.33, GNU ar/readelf
2.42. Rustc 1.95.0 edition 2024 -O overflow checks on, 16 codegen
units. Two builds agree on the selected insert section, fixups and
data. Only synthetic Rust runs. The standalone VecDeque probe rejected
length+1 and usize::MAX for all full lengths 0..63 with unchanged
content and capacity, expected payload and source location. All 64
end insertions succeeded. Publication search supplies valid indices.
This tests the helper contract and makes no claim of invalid index
reachability or native unwind behavior.

~~~sh
set -eo pipefail
p=research/work-items/RE-007-node115-u256-decimal-source/publication-bounds
python3 "$p/replay.py" | diff -u "$p/offline.log" -
~~~

Existing dependency registrations cover the code. No gate or additional
text window requested. Check the two Location records against current
data coverage before considering registration. Next isolate the
wrap_copy argument promotion in a split library build. Full insert,
allocation failure handling and caller identity remain open.
