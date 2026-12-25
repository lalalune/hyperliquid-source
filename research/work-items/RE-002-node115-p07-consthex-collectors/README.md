# RE-002 #11389: three rmp-serde collectors of the saved state equal node #115 under const-hex 1.14.1 (3 functions)

- Components: abci (2), foundation (1); dependency: vendored-crates (rmp-serde 1.3.0). Issue: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `4a41697b77`.
- Claim status: observation for bytes, unwind data, exception tables and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (7,226 bytes, 6,888 equal without masking) equal functions that rustc 1.95.0 emits for the harness of
`RE-002-node115-p07-mempool-address-txs` (the whole-state harness of `RE-002-node115-state-tree-writers` with const-hex 1.14.1), built with 9 and
5 codegen units for the harness crate: equal length, equal bytes outside the relocation fields, equal unwind program, byte-identical exception
table. `offline.log` is the raw output of `verify.py --rebuild --controls` (21 corrupted inputs rejected).

| Node function | Bytes | Raw equal | Build | Compiled function (`collect_seq` of `<&mut rmp_serde::encode::Serializer<&mut FallibleWriter> as Serializer>`) |
| --- | ---: | ---: | --- | --- |
| `0x412ad90` | 3,366 | 3,210 | u9 | `l1_map::Iter<FixedBytes<20>, Vec<(Time, SignedTx)>>`: `Mempool::address_to_txs`, second copy of `0x225beb0` |
| `0x52b2230` | 2,038 | 1,945 | u5 | `&IndexMap<User, ActionUserState>`: the exchange field `ust` |
| `0x52c5350` | 1,822 | 1,733 | u5 | `&BTreeSet<(u8, u32)>`: ordered set of (one byte, word) pairs |

Owners (observed): `0x412ad90` has one direct caller, `0x4210973` in the 2-field writer `0x4210800` (a registered copy of `0x275d6d0`) that
loads `address_to_txs` and `len`. `0x52b2230` is called at `0x5480bbe` and `0x5481b6e` in the two `Exchange` struct writers `0x5480950` /
`0x5481900` (abci), each right after the 3-byte field name `ust` is written. `0x52c5350` has no direct caller; its first and second copies
`0x222d8b0` / `0x4185b60` are registered under foundation by `RE-002-node115-state-tree-writers`, and this third copy follows them.
`research/work-items/RE-001-node115-function-owners` lists all three as leads of `crate:rmp_serde`.

## What is new

The base packet notes that a third copy of the state writers at `0x527....`-`0x534....` is not reached by its harness at any unit count from 1 to 16.
With const-hex 1.14.1 in place of 1.20.0, the 5-unit build reaches two functions of that copy (`0x52b2230`, `0x52c5350`), and the 9-unit build gives
the second copy of the Mempool collector. Unit counts are build devices, not claims about the node (which has 16 units per crate).

## Referenced functions

`records.json` `referents` states per symbol whether the harness compiles an equal body. Equal: the `write_array_len` / `write_uint` copies,
`encode_ssse3`, the `FixedBytes<20>` serializers, `Tuple::end`, `SerializeSeq::end`, growth and panic helpers. Not equal (tied to the node only by
their place in the caller): among others the `ActionUserState` writers `0x54a8880` / `0x54a8da0`, the `CValidator` element writers
`0x531fe80` / `0x5320910`, the B-tree iterators `0x37c3960` / `0x5138950`, the pair and inner sequence writers `0x41b9500` / `0x41c7ed0`.
The case bindings in `cases.json` were read from the node operands at the relocation fields and are checked for consistency (one symbol, one
address) and, where equal, against an equal compiled callee body.

## Reproduce

~~~sh
p=research/work-items/RE-002-node115-p07-consthex-collectors
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py                      # replay records.json and bodies.bin against the node
python3 -B $p/verify.py --rebuild --controls # rebuild with rustc 1.95.0 (HLM_TARGET sets the target directory)
~~~

## Limits

- One compiled body can fit several element types, so the type arguments are an example that compiles to these bytes.
- The harness lives in `RE-002-node115-p07-mempool-address-txs/harness`; this packet has no harness of its own.
- The callees listed as not equal are not reproduced here.
