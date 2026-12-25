# RE-006 node #115: RawBookDiff compact JSON writer (0x51cb5c0)

Component orderbook. Linux x86-64 hl-node #115 at artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One newly registered window, [0x51cb5c0, 0x51cbabd), 1,277 B: the complete .text FDE.

## Observations (from the target)

- The only caller is a tail jump at 0x506ec2a in the map entry writer 0x506eb70, which is
  reached from the `serialize_field` thunk 0x5209a40. That thunk loads the 13-byte key
  `raw_book_diff` and is called from the registered OrderAuxEvent writer 0x51ccfc0.
- The function reads a word at offset 0 of the value: 0 and 1 select one arm, 2 a second, 3 a third.
  So the first arm payload starts with an `Option` tag that also serves as the enum niche.
- Arm 0/1 writes `{"new":{` then the key `sz` (value at +0x10) through 0x507efc0. When the
  tag is 1 it also writes `insertBefore` (the Option at +0x0, value at +0x8) through 0x50796a0. When the tag is 0 it writes nothing for that key.
- Arm 2 writes `{"update":{` then `origSz` (+0x8) and `newSz` (+0x10), both through 0x507efc0.
- Arm 3 writes the quoted unit name `remove`.
- 0x507efc0 writes the key and then tail-jumps to 0x57cdcf0, a registered exact copy of the info-api
  amount-as-owned-decimal-string serializer. 0x50796a0 calls itoa 0x595a3b0 (u64).

## Source and inference

[harness/src/main.rs](harness/src/main.rs): a derived `Serialize` of

```rust
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum RawBookDiff {
    New { sz: Sz, #[serde(skip_serializing_if = "Option::is_none")] insert_before: Option<u64> },
    Update { orig_sz: Sz, new_sz: Sz },
    Remove,
}
```

`Sz` is an 8-byte newtype whose `Serialize` writes an owned decimal string. The Rust type and variant
names are inferences. Only the JSON names, field offsets and arm order come from the target.
`f64` for `Sz` and `u64` for `insertBefore` are layout stand-ins: the writer itself only passes
pointers to the value writers.
Instantiated for `&mut serde_json::Serializer<&mut Vec<u8>>` (compact formatter) in a binary named
`diff`, rustc 1.95.0, opt-level 3, ThinLTO, 16 codegen units, overflow checks, jemalloc.

## Comparison ([offline.log](offline.log))

`python3 verify.py --self-test --rebuild` builds the harness offline (Cargo.lock has only path
dependencies) and compares:

- 1,277/1,277 bytes equal outside 34 four-byte relocation fields. 1,156 bytes are raw-equal.
- 9 literal operands (the key and variant name texts) read equal bytes in the target.
- 6 PLT32 callees are byte-equal to the compiled callee bodies outside their relocations (escape
  writer, `sz` entry writer). These receive no new credit.
- Not shown equal: the `insertBefore` entry writer 0x50796a0 (target 569 B, compiled 910 B). So the
  value type of `insertBefore` and its writer are still open. `do_reserve_and_handle`, the
  `panic` GOT slot and two panic Location records (0x64a3ed0, 0x64a3ee8) were not compared.
- Controls: 6/6 damaged records (extent, digest, relocation list, literal byte, body byte) are rejected.

Probe decisions. These are negative results from probe builds; verify.py does not replay them. Without
`skip_serializing_if` the compiled body is 1,278 B and keeps the tag in a scratch register. With only
the enum and `to_vec::<RawBookDiff>` in the binary, `format_escaped_str` is not inlined (982 B). Keeping the
`to_vec` / `to_vec_pretty` companions of RE-001-node115-trade-dir-override gives the target inlining.

Not established: the crate partition and final link of the target, unwind and LSDA bytes, and the
`insertBefore` value type. No gate change.
