# RE-006 node 115 · placed-order clone + book insert wrappers 0x5187640 / 0x5187ac0 (partial, unmatched same-extent candidates)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`. Result:
**partial**. One compiled body has the full FDE extent of both functions (1144 bytes each) and differs from
them in 191 bytes outside the masked relocation fields (898 and 896 bytes raw-equal). It is not
byte-identical. The two windows are registered as comparisons (label "unmatched same-extent candidate"), not
as matches.

## Observations (from the bytes, see offline.log and records.json)

* 0x5187640 and 0x5187ac0 are 1144-byte FDEs with one body shape (they differ only in call displacements).
  0x5187640 is called from 0x518636a and 0x58ddaff, 0x5187ac0 from 0x518730a and 0x58de4df. The owners table
  (RE-001-node115-function-owners) lists both as unknown; the caller 0x51866a0 and both callees 0x590da50 /
  0x5905cf0 (15921 B each, the book insert that RE-008-node115-begin-block-spot-dust-place stubs) are
  `component:orderbook` leads, hence component `orderbook`.
* rdi is the returned value, rsi a 0xe0-byte placed order taken by value. The body clones it field by field
  (two heap buffers: 8-byte rows at +0x30 and an optional buffer of 32-byte rows at +0x58, each with
  `Layout::array` overflow checks, jemalloc `malloc` and `memcpy` through the GOT), calls the insert with
  (out, rdx, &clone, None, r9, stack r8), then writes `None` (tag 0x8000000000000000 at +0) and frees the
  error string when the insert failed, or copies the 0x58-byte success value, and finally frees the two
  buffers of the original. The unwind paths call the placed-order drop glue 0x51c7af0 (already registered,
  foundation), which this build reproduces byte-equal (records.json `callee_equal`).
* The differences (offline.log `--listing`): (1) node 115 copies the 16 bytes at +0xb8 after the stores of
  +0xc8/+0xd8/+0xdc, the build before them, which shifts the bytes between; (2) on the error path node 115
  loads the string capacity and pointer before storing the tag and tests `jle`, the build tests `je` and
  loads the pointer after; (3) node 115 copies the success value in two parts (0x38 + 0x20 bytes), the build
  as one 0x58-byte copy.

## Inferences

* Layout: the 0xb8-byte resting-order core recovered by RE-006-node115-order-core-clone at +0 (a two-variant
  head enum with a pointer-typed payload at +0, relationships with the children buffer at +0x30, optional
  builder info at +0x58, ...), then a 16-byte trigger at +0xb8, a 20-byte user at +0xc8 and a flag at +0xdc.
  Field names are stand-ins.
* Two source details are needed for this extent and frame: the trigger is declared (and cloned) after the
  user and the flag, and the placed-order `Clone` is a hand-written impl without an inline attribute. With
  derive(Clone) (or an inline attribute) rustc's MIR inliner inlines it into the wrapper and leaves a 184-byte
  core temporary; LLVM's MemCpyOpt stack-move then merges the 20-byte builder-address staging copy with a
  slice of that temporary and drops their lifetime markers, so the staging slot cannot share stack space
  with the insert result and the frame grows by 0x10 bytes (and the body by 3). These come from scratch
  builds and an LLVM pass dump that are not part of this packet's evidence.
* The insert's real argument and result types are not recovered; `inner` is a stub with the same ABI, and
  the success value type is a stand-in with the 0x58-byte size and the vector-capacity niche at +0.

## Unknowns

* Which source form gives the two-part success copy and the `jle` string free (scratch builds with
  Option<String>, Cow, niche enums with 1 to 27 unit variants, larger error structs and match / map_err forms
  did not).
* Whether the wrapper is a function or a closure body in node 115.

## Source and method

[harness/src/main.rs](harness/src/main.rs) has `wrapper` and the stand-in types. Built with cargo (rustc
1.95.0, ThinLTO, overflow checks, 16 codegen units, tikv-jemallocator 0.6.0 from `src/` vendor paths,
lockfile without registry packages). [verify.py](verify.py) (adapted from
RE-009-node115-abci-row-encoder-candidate) rebuilds it, compares the compiled body with both FDEs, resolves
every relocation field in the target and records the exact differing offsets; verification fails if those
offsets change.

## Reproduce

```sh
P=research/work-items/RE-006-node115-orderbook-placed-insert-candidate
python3 -B $P/verify.py --self-test           # records and negative controls, no build
python3 -B $P/verify.py --rebuild --listing   # rebuild (cargo +1.95.0, offline) and list the differences
python3 tests/test_placed_insert_candidate_115.py
```

Static analysis only: the binary is read as data and never executed; the harness is built, not run.
