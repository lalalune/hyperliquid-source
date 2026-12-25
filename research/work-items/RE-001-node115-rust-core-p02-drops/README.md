# RE-001: node 115 `Peekable<vec::IntoIter<T>>` drop glue (rust-core part 02, #11390)

Target: Linux x86-64 hl-node 115, sha256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured binary is read, never executed. Every number below is in [offline.log](offline.log) or
[census.json](census.json).

## Question

Two uncompared 83-byte FDEs on the rust-core part 02 list, 0x34abea0 and 0x4c325d0, have the same instructions:
an out-of-line call on the field at offset 0x110 (registered `vec::IntoIter<T>` drops of 0x110-byte elements,
0x3d63e10 and 0x59d1f30), then `cmp dword [rdi], 0x86; jbe` and a tail call that drops the 0x110-byte value at
offset 0. That is the shape of the drop of `Peekable<vec::IntoIter<T>>`: `iter` first, then
`peeked: Option<Option<T>>`, whose two `None` values sit in the niche of a u32 tag just above 0x86.
Does rustc 1.95.0 reproduce them?

## Method

- `crate/` is a project-authored workspace (MIT). `bin/src/main.rs` defines `F110`, a `repr(C)` 0x110-byte
  element whose first field is a `repr(u32)` enum with 135 values (0..=0x86) and which has an
  `inline(never)` destructor. A `keep` helper takes the address of the drop glue of
  `Peekable<vec::IntoIter<F110>>`. tikv-jemallocator 0.6.0 is the global allocator. Release profile: opt-level 3,
  overflow checks, ThinLTO, 16 codegen units, `-C save-temps` (`build.sh`).
- `census.py` is the census of RE-001-node115-p06-l1map-drops-ptr (own `plan.json`) with three changes: minimum
  body size 48 instead of 96 bytes, minimum unmasked size 32 instead of 64, and the bin crate own post-LTO
  objects (`CRATE-*.CRATE.*-cgu.*.rcgu.o`) added to the object list. It compares every post-ThinLTO function
  with every uncovered complete `.eh_frame` FDE of the same length and checks each masked field before it
  selects a window.

## Observations

- 2 windows, 166 bytes, equal outside 5 relocation fields each; 128 bytes raw-equal. A second clean build gives
  the same bodies (`--verify --rebuild` in offline.log).
- Masked fields per window: 3 direct calls whose #115 destinations are function starts, 1 GOT slot that holds a
  function in #115, 1 PLT call (`_Unwind_Resume`).

## Inference and limits

- `F110` is a layout stand-in. The real element type is not identified; its drops at 0x34a63a0 and 0x4c2c400 are
  registered by other entries under names this packet does not confirm. The owners table classes both FDEs as
  `sysroot:alloc` leads (one caller each, 0x35411d0 and 0x4d08d80, both uncompared). That the callers are BTreeMap
  bulk builds (`DedupSortedIter` wraps a `Peekable`) is a hypothesis, not checked.
- Compiler-generated drop glue of a core iterator adapter: tagged `rust-core`, research allocation `foundation`,
  no first-party credit. Callee identities are not verified (relocation fields are masked). No gate changes.

## Negative result kept in the harness

The crate also builds stand-ins for the 68-byte drops 0x22fca20 and 0x2301050: an `Arc` at 0x58 or 0x68 that is
dropped first, then a `Vec` of 0x168-byte elements at 0x20 or 0x30, whose drop #115 calls out of line at
0x23121e0. `crate/up` is built with `-Zshare-generics=yes` by `crate/rustc-wrap.sh` (a build device), so the
`Arc<String>::drop_slow` call goes through the GOT as in #115 (sysroot instance 0x5a8e7c0), but rustc inlines
the vector drop and the bodies are 0xd3 bytes, not 0x44 (offline.log). An uncommitted LLVM inline-remark build
showed the inner drop inlined at cost 235 against threshold 250. These two FDEs stay uncompared.

## Reproduce

```sh
bash research/work-items/RE-001-node115-rust-core-p02-drops/build.sh work/p02-a
python3 research/work-items/RE-001-node115-rust-core-p02-drops/census.py --packet research/work-items/RE-001-node115-rust-core-p02-drops --verify --rebuild work/p02-a/release/deps
python3 tools/run_tests.py --only tests/test_node115_rust_core_p02_drops.py
```

The build needs rustc 1.95.0 and the crates in `crate/Cargo.lock` in the local cargo cache; the test needs only
the committed files and the target.
