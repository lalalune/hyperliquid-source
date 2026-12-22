# RE-002 · Node #115 matchit route tree node clone (0x2323e60)

Component: foundation, dependency `vendored-crates` (published crates matchit 0.7.3 and axum 0.6.20; not first-party credit). Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

One window, `0x2323e60..0x23242d6` (1,142 bytes), is reproduced by a compiled build of the unmodified published crates: the same extent as the `.eh_frame` FDE and **0 differences outside relocation fields** (1,054 raw-equal bytes; the other 88 bytes are relocation fields). [records.json](records.json) maps every relocation to its #115 destination. The four direct calls reach the function itself and two drops whose bodies this build also reproduces (`0x2314b90`, drop of `Vec<Node<RouteId>>`, 172 B; `0x230fc60`, drop of `Vec<Vec<u8>>`, 124 B). Both drops are already registered by other packets and are not credited here. [offline.log](offline.log) holds the commands and outputs.

## Observations

- The part list labelled this function `Relationships::fmt`; that label is wrong. The body clones a 0x70-byte recursive value: an `Option<u32>` at +0x60, three byte vectors cloned with `malloc` + `memcpy` (+0x00, +0x30, and the elements of a `Vec<Vec<u8>>` at +0x18), a `Vec` of itself at +0x48 (element size 0x70, overflow bound `0x124924924924924`, direct recursive `call 0x2323e60`), a `u32` at +0x68 and two bytes at +0x6c/+0x6d.
- That is matchit 0.7.3 `impl<T: Clone> Clone for Node<T>` (`src/tree.rs`, hand-written impl) with `T = axum::routing::RouteId`. The owner table (RE-001 owners.tsv.gz) gives `crate:axum` for this function (rule callers-dependency); its callers are `0x2a8f060` and `0x2a8faf0`.
- The body ends with `mov rax, rdx` (the sret pointer is returned), so in #115 this function is not internal to one codegen unit after ThinLTO, while the `Vec` clones it calls are fully inlined.

## Build

[harness](harness) is a two-crate workspace: `mrlib` (an axum 0.6.20 router built and cloned) and `mrbin` (binary with tikv-jemallocator 0.6.0 as global allocator). Toolchain rustc 1.95.0, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `CARGO_INCREMENTAL=0`, `-C save-temps`; `mrlib` uses `codegen-units = 5`. The final code is read from the `mrbin-*.rcgu.o` objects after ThinLTO. Cargo.lock pins every crate (matchit 0.7.3, tokio 1.53.1).

`mrlib::company::mix` is a build device, not node code: a non-generic module of 150 arithmetic steps whose only purpose is the codegen-unit split. Without it, or at other unit counts, the clone comes out differently ([search.py](search.py) rebuilds each row; output in offline.log):

| `mrlib` units | company steps | clone size | note |
|---|---:|---:|---|
| 1 | 0 | 1,139 | all inlined, but internal: the final `mov rax, rdx` is missing |
| 2 | 0, 150, 200 | 456 | `Vec` clones out of line |
| 3, 4, 5, 6, 8 | 0 | 507 | `Vec` clones out of line |
| 7 | 0 | 1,290 | inlined after LTO import, extra `js` capacity checks |
| 4 | 150 | 1,290 | as above |
| 6 | 150 | 507 | `Vec` clones out of line |
| 5 | 150 | **1,142** | equal to #115 |

Inference (not proved): in #115 the node crate placed `Node::clone` in one unit together with the `alloc` slice and `raw_vec` helpers it inlines before LTO, and its callers in another unit. The node crate real partition is unknown; the company module only reproduces that arrangement in a small crate.

## Reproduction

    python3 research/work-items/RE-002-node115-matchit-node-clone/verify.py               (check committed records against #115)
    python3 research/work-items/RE-002-node115-matchit-node-clone/verify.py --rebuild     (rebuild; needs rustc 1.95.0 and the cargo registry cache)
    python3 research/work-items/RE-002-node115-matchit-node-clone/verify.py --self-test   (negative controls)
    python3 research/work-items/RE-002-node115-matchit-node-clone/search.py 1:0 5:150     (search builds, units:company steps)

The controls change one body byte, the target digest, the start, one relocation, a callee size and a callee destination, and duplicate the window; each is rejected. The target is never executed.

## Unknowns

The call sites `0x2a8f060` and `0x2a8faf0` (axum router clone paths) are not reproduced here. Unwind records are left to the bulk unwind comparison.
