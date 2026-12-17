# RE-009 #3923 · vec::IntoIter drop with 104-byte elements (0x59d11c0)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The registered abci windows `node115-fp-w9-abci-5afa3b0` and `-5afa5d0` call
0x59d11c0 at four sites (0x5afa58e, 0x5afa5bc, 0x5afa7ae, 0x5afa7dc). No window
covered it. This packet rebuilds it.

## Evidence

Change types: non-ui

Proof of change: [probe.rs](probe.rs) declares a 104-byte element `Tree`
(three `String` fields, a `Vec<Tree>` and a `u64`) and drops a
`vec::IntoIter<Tree>`. [record.py](record.py) compiles it with rustc 1.95.0
(`-Clto=thin -Ccodegen-units=16`, the RE-002 root-group flags, jemalloc
`sdallocx` allocator) and compares `<IntoIter<T, A> as Drop>::drop` with the native
FDE body.

| Native | Bytes | Non-relocation equal | Relocations bound |
| --- | ---: | ---: | ---: |
| 0x59d11c0 | 188 | 164 / 164 | 6 |

The body is relocation-qualified, 188 bytes, newly registered as
`node115-fp-abci-tree-intoiter-drop-59d11c0` with `dependency: rust-alloc`: it is
alloc's generic, not first-party code. Bound destinations: the element
drop 0x59508a0 (twice: the loop and the unwind loop), `_rjem_sdallocx` through
GOT 0x64df4a0 (twice), `_Unwind_Resume` 0x63f0a50 and `panic_in_cleanup` through
GOT 0x64df4c0. An opcode mutation is rejected and a destination mutation is
detected.

Observations (bytes): the iterator is `buf, ptr, cap, end`; the remaining
count is (end - ptr) / 104 through the multiplier 0x4ec4ec4ec4ec4ec5; each
element is dropped by a call to 0x59508a0, then the buffer of cap × 0x68
bytes is freed. 0x59508a0 (open, not compared) tests a niche-encoded tag in
the word at element +8 and walks a nested `Vec` of 0x68-byte elements or a
B-tree iterator, so the element is a recursive tree value.

Census: the compiled body is also relocation-qualified against four other
188-byte FDEs, 0x2823500, 0x3d65550, 0x59d2210 and 0x59d3c70. Each calls a
different element drop (0x2779110, 0x3d54f90, 0x594b480, 0x5946e00), so they
are the same generic for other 104-byte element types. They are not claimed
or registered here.

Unknowns: the real element type and its drop 0x59508a0. The `Tree` fields are
stand-ins that only fix the size and keep the element drop out of line.

Controls: two enum stand-ins of the same size let rustc inline part of the
element drop, giving 268 and 252 bytes, neither relocation-qualified.

Test results: [test_abci_tree_intoiter_drop_115.py](../../../tests/test_abci_tree_intoiter_drop_115.py)
rechecks the body against the binary, the relocation masks, a byte
mutation, the bound destinations, call sites, census and registry window.

Runtime logs: [offline.log](offline.log), rustc 1.95.0 on Linux x86-64. No
captured code was run. No gate change.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-tree-intoiter-drop/record.py --out work/abci-tree-intoiter
python3 -B -m unittest tests/test_abci_tree_intoiter_drop_115.py
(cd research/work-items/RE-009-node115-abci-tree-intoiter-drop && sha256sum -c MANIFEST.sha256)
```

Pass --write to regenerate bodies.bin and compiled.json.
