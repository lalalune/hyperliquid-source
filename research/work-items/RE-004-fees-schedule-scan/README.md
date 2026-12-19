# RE-004 #3913 FeeSchedule finiteness scan

Component fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2eb80429e52fd1e2815e1e98aa3fc31259969285. Static analysis only.
The new comparison covers the complete scan. The enclosing validator
and full-component identity remain open.

## Observations

The only direct caller found by the indexed text scan is 0x36a1c20.
At 0x36a2649 the caller takes the address of rsp+0x140 and calls
0x3d3b6c0 at 0x36a2651. It tests AL and branches to 0x36a2ad6 on
nonzero. The scan occupies [0x3d3b6c0,0x3d3bb55) in ELF virtual
addresses, with FDE at 0xe5c8a8. Its only direct call is at 0x3d3bac3.
See [the earlier disassembly](../RE-001-node115-fee-schedule-finite/callee.objdump.txt)
and [caller construction](../RE-001-node115-fee-schedule-finite/caller_state.objdump.txt).
The last end pointer occupies offsets +0xe8 through +0xef inclusive,
giving a 240-byte state in this reconstruction.

[model.rs](model.rs) infers a resumable prefix of four flattened
vectors, four more slices in the observed order 5, 6, 9, 8 and a
two-value slice. A separate optional iterator over destinations follows.
After exhausting the prefix the scan clears its option and continues
through either the two spans of a deque or a B-tree. A hit consumes the
offending value and returns true. Masking the sign and comparing above
0x7fefffffffffffff rejects either infinity and all NaN payloads. This
models the rejection step only. The source types and exact iterator
expression in the original program are unknown.

## Compiled comparison

Two local ThinLTO library builds of independently authored Rust produce
the same STT_FUNC and relocation records. Of 1,173 bytes, 1,169 agree
raw. The one R_X86_64_PLT32 field at +0x404 binds the actual tree
iterator symbol to 0x37c7260 with addend -4. Replaying S + A - P gives
1,173 equal bytes with no masks. There are no other data, vtable or
indirect references in this body. CIE and CFI agree after resolving the
FDE back pointer and start. There is no LSDA on the scan. The same
extent and non-relocation bytes occur at just this indexed start.

The same objects also place the [previously registered tree step](../RE-002-node115-wave20-mono-link/)
at [0x37c7260,0x37c7474), 516/532 raw. Its two PC32 references bind
the navigate.rs panic locations at 0x646ebd8 and 0x646aa60, and two
GOTPCREL fields bind the unwrap_failed slot 0x64df830. The replay checks
the path bytes, both locations, slot contents, LSDA, personality and CFI.
Only four trailing DW_CFA_nop bytes are removed from the helper's object
FDE for comparison, preserving the original in census.json. No helper
or twin credit. Transitive panic behavior, upstream schedule construction,
linker layout, the component denominator and whole-ELF identity remain
unresolved. The next target is the validator's vector materialization
before 0x36a2649. No progress gate change.

## Controls and replay

The single-chain Rust control also emits 1,173 bytes. It tests magnitude
at least 0x7ff0000000000000 in the tree loop. The equivalent immediate
and branch differ in eight bytes outside the call field and fail placement.
The replay checks every one-bit change to both linked bodies, displaced
bindings and adjacent starts. Rust tests cover 336 placements of signed
IEEE boundaries across the inputs and both map forms, resumption through
a wrapped deque, empty inputs and a multilevel tree.

Run from the repository root with rustc 1.95.0, Python 3.12.3, Capstone
5.0.7 and pyelftools 0.33. Only the Rust standard library is needed.
The build log records the compiler and model digest. The census retains
raw bytes, hashes, extents, fields and unwind records. No captured code runs.

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-schedule-scan
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_fee_schedule_{finite,gate,post,sources}_static.py tests/test_fee_window_scan115.py tests/test_node115_fee_window_order_static.py
python3 research/work-items/RE-001-node115-fee-map-iteration/verify.py --target artifacts/node/115/hl-node
```

Regenerate with `python3 -B "$p/census.py" --write`, then apply
`python3 -B "$p/register.py"` and `make catalogue`.
