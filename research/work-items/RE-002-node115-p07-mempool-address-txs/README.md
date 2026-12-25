# RE-002 #11389: Mempool address_to_txs MessagePack collector equals node #115 (1 function)

- Component: abci; dependency: vendored-crates (rmp-serde 1.3.0). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `853bce2590`.
- Claim status: observation for bytes, unwind data, exception table and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function of the node, `0x225beb0`-`0x225cbd6` (3,366 bytes, 3,217 equal without masking), equals the function that rustc 1.95.0
emits for the harness in this packet: equal length, equal bytes outside the 43 relocation fields, equal unwind program, byte-identical exception table.
`offline.log` is the raw output of `verify.py --rebuild --controls` (7 corrupted inputs rejected) and the diffs against the base harness and the
published const-hex 1.14.1.

| Node function | Bytes | Raw equal | Compiled function |
| --- | ---: | ---: | --- |
| `0x225beb0` | 3,366 | 3,217 | `<&mut rmp_serde::encode::Serializer<&mut FallibleWriter> as Serializer>::collect_seq::<l1_map::Iter<FixedBytes<20>, Vec<(Time, SignedTx)>>>` |

Owner (observed): the only direct caller is at `0x275d843`, in the field writer that loads the field names `address_to_txs` (`0x5f6faa`) and
`len` (`0x5f6fb8`), next to the serde string `struct Mempool with 2 elements`. The function writes `Mempool::address_to_txs`, a map from a
20-byte address to a list of (time, signed transaction) pairs.

## Harness

`harness/` is a copy of the whole-state harness of `RE-002-node115-state-tree-writers` (build `u6`: 6 codegen units for the harness crate,
vendored rmp-serde 1.3.0 with its one `#[inline(always)]` line). No Rust source line is changed. The one change is the const-hex version:

- `harness/vendor/const-hex-1.14.1`: the published const-hex 1.14.1 sources (`src/` byte-identical, see `offline.log`). Its `Cargo.toml` drops the
  optional `hex` and `proptest` dependencies and the dev-dependencies, so that the workspace resolves offline; no enabled feature changes.
- const-hex 1.14.1 needs cpufeatures 0.2, so the patch entry points at the repo vendor copy `cpufeatures-0.2.17` instead of `0.3.1`.

Why: the base harness (const-hex 1.20.0) builds this collector at 3,186 bytes. The address key goes through the alloy-style `FixedBytes`
`Serialize` (hex text for readable formats, bytes otherwise). In the node the collector calls `const_hex::arch::x86::encode_ssse3` `0x2a31790`
directly (offsets +0x2f0 and +0x3b3); with const-hex 1.20.0 that call is not made from the collector. With 1.14.1 the collector has the node 3,366
bytes and every call site lines up. That #115 links const-hex 1.14.x agrees with the earlier finding that alloy code in #115 inlines
`type_check_fail` only with const-hex 1.14.1 (vendored-crates notes, 2026-12-18); the exact patch release is not proven by this function.

## Referenced functions

`records.json` `referents` states per symbol whether the harness compiles an equal body. Equal: both `write_array_len` copies, `encode_ssse3`
`0x2a31790`, the two `FixedBytes<20>` serializers `0x298ac30` / `0x298c770`, `Tuple::end` `0x22999e0` / `0x22997f0`, `SerializeSeq::end`
`0x227e1b0` / `0x227e2e0`, `do_reserve_and_handle`, `handle_error`, `std_detect` initialisation, `panic_const_add_overflow`. Not equal (tied to the
node only by their place in the caller): the buffered (time, signed transaction) pair writer `0x2286e50` (693 bytes built, 709 in the node), the
buffered inner sequence writer `0x2293900` (753 / 804) and the B-tree iterator `0x23876e0` (506 / 538). `SignedTx` is a stand-in type of the base
harness. Every relocation field resolves to one node address per symbol; the case bindings in `cases.json` were read from the node operands at
those fields and are checked for consistency (one symbol, one address) and, where the list above says equal, against an equal compiled callee body.

## Reproduce

~~~sh
p=research/work-items/RE-002-node115-p07-mempool-address-txs
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py                      # replay records.json and bodies.bin against the node
python3 -B $p/verify.py --rebuild --controls # rebuild with rustc 1.95.0 (HLM_TARGET sets the target directory)
~~~

The harness diff in `offline.log` is filtered (vendored const-hex files and the Cargo.lock header line omitted); the `exit` line after it is that of the filter.

## Limits

- One compiled body can fit several element types, so the type arguments are an example that compiles to these bytes.
- The pair writer, inner sequence writer and iterator listed above are not reproduced here.
- The other functions of the base harness were not re-checked under const-hex 1.14.1; this packet registers only `0x225beb0`.
