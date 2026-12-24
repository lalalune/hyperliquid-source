# RE-001 · dex-registry margin tables: Vec<RawMarginTable> collect over an L1Map (0x5b81cc0, 0x234eb30)

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `dex-registry`, dependency `rust-alloc` (the compared function is an alloc generic over the foundation
  L1Map iterator). Basis: the callers `0x2c44c50`, `0x55a72e0` and `0x55a8820` lie between registered dex-registry
  windows (open interest caps via clearinghouses at 0x2c44900 / 0x55a6f90, register asset on main clearinghouse
  at 0x2c46080 / 0x55a9d60); this is address proximity, not a proven owner.
  Allocated from the rust-alloc part list p02 (shape dc8a48d5ac, issue 11390).
- Question: which source gives the two 1002-byte collectors at `0x5b81cc0` and `0x234eb30`?

## Result

`verify.py --write` builds `callee.rs` and `probe.rs` as rlibs and links them into a small executable with ThinLTO.
The compiled `<Vec<T> as SpecFromIterNested<T, I>>::from_iter` for
`m.iter().filter(|(id, _)| **id > 50).map_while(|(_, t)| to_raw(t)).collect::<Vec<RawMarginTable>>()` equals both
complete #115 FDEs outside its 14 relocation fields: 0 non-relocation differences, raw-equal 953/1002 and 948/1002
(2,004 bytes in all). `offline.log` has the commands and every number.

The build needs `-Cllvm-args=-inline-threshold=100`, as in `RE-001-node115-l1map-values-collect-v184` and
`RE-001-node115-dex-map-key-collect`. The default threshold gives a 1,342-byte collector (ThinLTO inlines
`btree_map::Iter::next` into the loop; #115 calls it out of line twice). 4 units with the flag give the same body;
1 unit inlines the collector into `mw_a`.

## Observations

- Iterator: the bare 0x48-byte L1Map `Iter` (qword tag 2 = ring of 0x48-byte rows); both closures capture nothing.
  Rows: a u32 id at +0, compared unsigned with 50 (`cmp dword [row], 0x32; ja` keeps the row), the table at +8.
- Tree nodes: `next` at `0x513ea30` / `0x238ba20` (548 B) read the parent index at +0x2f4 and the length at +0x2f6:
  8 + 11 x 4 + 11 x 64, so a 4-byte key and a 64-byte value.
- Each kept row goes to GOT slot `0x64e5058` (RELATIVE `0x469bca0`, unregistered, next to the risk
  `RawMarginTier` serializer at `0x469c500`) with an sret pointer and the table pointer. A capacity word of
  `i64::MIN` in the 48-byte result ends the collection without a residual store, which is `map_while` (a
  `collect::<Option<Vec<_>>>()` shunt would add a residual pointer to the iterator).
- The result rows are 48 bytes, allocated 4 at first (`0xc0` bytes), and their cleanups call the registered
  drops `0x5b251b0` / `0x2310f30` (String at +0, 16-byte rows at +0x18) and `0x5b28710` / `0x2315120`
  (labelled RawMarginTable by RE-010-i3912-action-traits-clone-debug). This matches `RawMarginTable` in
  `src/clearinghouse/src/margin_table_registration.rs` (description String, Vec of 16-byte RawMarginTier).

## Inference and stand-ins

- `MarginTable` (64 bytes) and the body of `to_raw` are stand-ins; `RawMarginTable` / `RawMarginTier` copy the
  repository layout. Only sizes, alignment, the drop glue and the signature of `to_raw` reach the compared code.
- Reading the filter as custom tables above id 50 is an inference from the constant.
- The relocation fields are masked and bound to the node destinations listed in `offline.log`; nothing in the
  body was filled from #115.

## Not established

- The real MarginTable type, the conversion at 0x469bca0, and the owner of the callers beyond address proximity.
- Why #115 keeps `Iter::next` out of line at the default inline threshold.

## Reproduce

    python3 research/work-items/RE-001-node115-dexreg-margin-table-raw-collect/verify.py
    python3 research/work-items/RE-001-node115-dexreg-margin-table-raw-collect/verify.py --build
