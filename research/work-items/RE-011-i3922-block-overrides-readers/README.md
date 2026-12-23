# RE-011 #3922 · BlockOverrides reader and three quantity readers

Component evm-rpc. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe code and checker are MIT. Dependencies keep their own licenses.
The checker reuses the frame and reference comparators of
RE-011-i3922-using-big-blocks and RE-011-i3922-evm-rpc-server-macro.
No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e,
LLVM 22.1.2). Only the locked fetch needs registry access. Use fresh paths.

```sh
set -e
p=research/work-items/RE-011-i3922-block-overrides-readers
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"
for v in a1 b1 a2 b2; do bash "$p/build.sh" work/bov_$v ${v:0:1}; done
python3 -B "$p/check.py" work/bov_a1 work/bov_b1 work/bov_a2 work/bov_b2 >work/bov.log
cmp "$p/offline.log" work/bov.log
```

`--write` refreshes readers.bin and records.json. `--register` upserts the
windows after an overlap check. Nothing built here is run, and neither is the
captured node.

## Result

| start | bytes | function | variant |
| --- | ---: | --- | --- |
| 0x1e5e8e0 | 10,490 | serde_json `deserialize_struct` for alloy `BlockOverrides` | a |
| 0x29a0530 | 325 | optional u64 quantity field wrapper | a |
| 0x29aec70 | 355 | optional u8 quantity field wrapper of `TransactionRequest` | a |
| 0x29fee40 | 1,501 | ruint `Uint<8, 1>` reader | b |

Three of them are registered from this packet. Main registers 0x29a0530 from another
packet, so its comparison here is a replay only.

Four functions, 12,671 bytes, equal to the target outside relocation fields,
with the same CIE, CFA program and LSDA rows. Both builds of each variant give
the same bytes. None is identical including its relocation fields.

The source is a small library that reads the argument types of eth_call with
the published crates: alloy-rpc-types-eth 2.1.1, alloy-serde 2.6.1,
alloy-primitives 1.6.1, serde 1.0.229 and serde_json 1.0.152 with raw_value and
unbounded_depth. The versions come from the earlier packet for the caller.

## Observation

0x1e5e8e0 is called only from 0x2b86ec0, the boxed BlockOverrides reader.
Its field arms call 0x29a0530 four times, and the TransactionRequest reader
0x1e26230 calls 0x29a0530 three times.

The bytes depend on how rustc groups code into codegen units. The match needs
alloy_serde's `opt::deserialize::<u64>` in the same unit as the BlockOverrides
field wrappers, away from ruint's reader and from the struct reader. When they
are apart, the struct reader calls the quantity function directly and comes out
one byte short, with the gasLimit arm placed later. ballast/a.rs and ballast/b.rs
are filler modules that only change this grouping (7 and 6 units). They
are a compiler experiment. They are not evidence of any source in the node, and
the node's real unit layout is not established.

## Inference

Several wrappers compile to the same 325 bytes, for both BlockOverrides and
TransactionRequest. The name recorded for 0x29a0530 is the first of them. The
mixed callers suggest that identical bodies were merged in the target.

## Limits

- References: `offline.log` counts equal, open and differing ones. Open ones are
  imports without a body here. Differing ones are callees that this build has
  with other bytes: serde_json peek_error 0x1d75420, error 0x1d77b20 and
  parse_str 0x5c56b60, the BTreeMap dying_next 0x2444fa0, the u64 reader
  0x29ffb40 in variant a, the u8 reader 0x29fee40 in variant a (matched in b),
  and drop glue at 0x29e1a00 and 0x29ecce0. No data reference is wrong.
- The neighbouring `Uint<128, 2>` reader 0x2a00130 is not claimed. Variant b
  gives 1,482 bytes against 1,479: one extra `mov rax, rbx` before the return.
- No single variant tried produces all four functions at once.
- Unplaced objects only. Final link placement and runtime behaviour are untested.

Controls in check.py: a changed code byte, changed data objects, a shortened
frame, a changed opcode and an omitted relocation field are all rejected.
