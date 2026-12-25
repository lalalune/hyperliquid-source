# RE-002 #11389: Book user_states MessagePack collectors and BookUserState clone equal node #115 (4 functions)

- Component: orderbook; dependency: vendored-crates (rmp-serde 1.3.0) for the two collectors. Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a928db3458`.
- Claim status: observation for bytes, unwind data, exception tables and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (3,904 bytes, 3,657 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this
packet: equal length, equal bytes outside the relocation fields, equal unwind program, byte-identical exception table. `offline.log` is the raw output of
`verify.py --rebuild --controls` (28 corrupted inputs rejected) and the source diff against the base harness.

| Node function | Bytes | Raw equal | Compiled function |
| --- | ---: | ---: | --- |
| `0x2207b60` | 1,581 | 1,499 | `<&mut rmp_serde::encode::Serializer<&mut FallibleWriter> as Serializer>::collect_seq::<l1_map::Iter<User, book::BookUserState<PerpMarket>>>` |
| `0x2254550` | 1,581 | 1,498 | the same for `BookUserState<SpotMarket>` |
| `0x2454c10` | 371 | 330 | `<book::BookUserState<PerpMarket> as Clone>::clone` |
| `0x2454d90` | 371 | 330 | `<book::BookUserState<SpotMarket> as Clone>::clone` |

The two collectors write `Book::user_states` (an `L1Map<User, BookUserState<M>>`) for perp and spot books. The two clones were registered on main as
differing-callee copies (`node115-dcopy-2454c10`, `node115-dcopy-2454d90`, placed-operand method, labelled after a row clone at `0x39161e0`); this packet
compiles them from source and replaces those entries (kept as `prior_candidate`).

## Harness

`harness/` is a copy of the whole-state harness of `RE-002-node115-state-tree-writers` (same Cargo.lock, vendored rmp-serde 1.3.0 with its one
`#[inline(always)]` line, build `u6`: 6 codegen units for the harness crate) with one source change in `harness/l/src/book.rs`:
`BookUserState` no longer derives `Clone`; it has a hand-written field-by-field `Clone` marked `#[inline(never)]`.

Why: `BookUserState` serializes through `#[serde(into = "UserStateSerde<M>")]`, so its `Serialize` clones the value, converts it and drops the result.
rmp-serde first probes every tuple element with `OnlyBytes`. In the node the collector holds that probe inline as three calls: clone `0x2454c10`,
conversion `0x2399fa0`, drop `0x243a4f0` (offsets +0x380, +0x395, +0x3a2 of `0x2207b60`). With the derived clone the base harness inlines the clone into
an out-of-line 465-byte `serialize::<OnlyBytes>` and its collector is 1,572 bytes with a smaller frame (`sub rsp, 0x128` against `0x1d8`). With the clone
out of line the probe is inlined and the collector has the node 1,581 bytes. `#[inline(never)]` is a build device: that the node keeps the clone as a
separate function is observed (it is a call target); how the original source keeps it out of line is not known.

## Referenced functions

`records.json` `referents` states per symbol whether the harness compiles an equal body. Equal: `write_array_len`, `write_uint`, the buffered pair
writers `0x228cbf0` / `0x2291490`, the two clones, `Tuple::end` `0x22997f0`, `MaybeUnknownLengthCompound` `0x227e2e0`, `handle_error`,
`panic_const_add_overflow`. Not equal (tied to the node only by their place in the caller, as in the base packet): the conversion
`From<BookUserState> for UserStateSerde` (1,297 bytes built, 368 in the node), `drop_in_place::<UserStateSerde>` (319 / 156), the direct
`BookUserState::serialize` (1,014 / 1,013), the user element writer `0x2297f40` (356 / 357) and the B-tree iterator `0x23872a0` (508 / 540).
Every relocation field resolves to one node address per symbol. The bindings in `cases.json` were read from the node operands at those fields and
are checked for consistency (one symbol, one address) and, where the list above says equal, against an equal compiled callee body.

## Reproduce

~~~sh
p=research/work-items/RE-002-node115-p07-book-user-states
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py                      # replay records.json and bodies.bin against the node
python3 -B $p/verify.py --rebuild --controls # rebuild with rustc 1.95.0 (HLM_TARGET sets the target directory)
~~~

## Limits

- One compiled body can fit several element types, so the type arguments are an example that compiles to these bytes.
- The conversion, drop and direct serializer listed above are not reproduced here.
