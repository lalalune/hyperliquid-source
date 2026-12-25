RE-012 · node #115 Vec drops rebuilt from layout-equivalent Rust types (rust-alloc-p02)
=====================================================================================

Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured binary is never executed. Component `foundation`, dependency `rust-alloc`; no gate changes.

Observations (committed output: offline.log, records.json)
----------------------------------------------------------

- `0x2324ec0` (359 B, FDE 0x2324ec0..0x2325027) is `<Vec<T> as Drop>::drop` for a 0xe0-byte element. All five
  direct callers (0x22fa1a7, 0x26a8017, 0x29e1217, 0x29e6037, 0x29e9a4f) sit at offset 7 of
  `drop_in_place<Vec<_>>` wrappers; the owner table (RE-001-node115-function-owners) gives `sysroot:core`,
  rule callers-dependency.
- Per element the node calls `0x23114c0` on the field at +0x20, then, when the u64 tag at +0 is non-zero, builds a
  B-tree `IntoIter` from +8/+0x10/+0x18 inline and calls `IntoIter::dying_next` 0x2447f90 until it returns None
  (keys and values need no drop). `0x2447f90` allocates 0xe8-byte leaves and 0x148-byte internal nodes, so
  key + value = 20 bytes. Cleanup calls `BTreeMap::drop` 0x246e3a0 on +8 and the element drop glue 0x2311c70.
- `probe/main.rs` (module `m`) models the element as `E2324ec0 { a: L23114c0, b: Option<BTreeMap<[u8; 20], ()>> }`
  where `L23114c0` is a 0xc0-byte stand-in whose `Drop` calls `n115_23114c0`. Built by `build.sh`
  (rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, thin LTO, `-C llvm-args=-import-instr-limit=50`).
- `tools/packet.py --check`: 1 function, 359 bytes, 333 raw-equal, 0 differences outside 7 relocation fields;
  operands 5 equal (BTreeMap::drop body equals 0x246e3a0, drop_in_place<E2324ec0> body equals 0x2311c70,
  panic_in_cleanup x2, _Unwind_Resume), 1 stand-in (n115_23114c0 -> 0x23114c0, that address), 1 registered
  (dying_next -> registered window node115-w20-sysroot-mono-2447f90). 20 one-bit changes and a one-byte shift are rejected.

Negative results (negative.sh, in offline.log)
----------------------------------------------

- Default flags: our `Vec::drop` is 969 B because ThinLTO imports `dying_next` and inlines it; the node calls it.
  `-inline-threshold=100` gives 119 B (B-tree drop not inlined). Only `-import-instr-limit=50` gives 359 B. That flag
  is a diagnostic stand-in for whatever kept `dying_next` out of line in the node build (its 20+ node callers suggest
  it lives in another unit); it also changes our own `dying_next` to 671 B (node form is 938 B, as in the default build).
- `0x2327610` (500 B, on the same part list) is the same pattern for a 0x38-byte element: `BTreeSet<String>` at +0x20
  (dying_next 0x24495b0, 0x118-byte leaves) dropped first, then `Vec` of 0x30-byte rows starting with a String at +0,
  cleanup 0x230d290 (`drop_in_place<Vec<Id48>>`) and 0x230f200. The probe type `E2327610` gives a 345-byte element drop
  equal in size to 0x230f200, but its `Vec::drop` is 116 B (element drop not inlined) at default and import-limit
  settings, 372/450/354 B at inline thresholds 300/500/1000. Not matched; not registered.

Inferences and unknowns
-----------------------

- The element types are layout stand-ins. 0x23114c0 is registered only as a differing-callee copy of
  `drop_in_place<ValidatorL1VoteAction>` (node115-dcopy-23114c0); the real owner type of the element is not established.
- 0x2311c70 is equal to our compiled `drop_in_place<E2324ec0>`; it is already registered (node115-dcopy-2311c70) and
  is not claimed here.

Reproduce
---------

    bash research/work-items/RE-012-node115-alloc-p02-vec-drops/build.sh OUT
    python3 -B research/work-items/RE-012-node115-alloc-p02-vec-drops/tools/packet.py research/work-items/RE-012-node115-alloc-p02-vec-drops --rebuild --objects OUT/objects
    python3 -B research/work-items/RE-012-node115-alloc-p02-vec-drops/tools/packet.py research/work-items/RE-012-node115-alloc-p02-vec-drops --check
    bash research/work-items/RE-012-node115-alloc-p02-vec-drops/negative.sh OUT

Writing the packet (`--write --objects OUT/objects --lib <sysroot libcore rlib>`) needs the libcore rlib so that
`panic_in_cleanup` resolves. New code is MIT.
