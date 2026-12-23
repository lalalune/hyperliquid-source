# RE-004 #3913 · Which inlining order gives the FeeRow writers their key guards?

Task RE-004, fees, issue #3913. Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Reference tree 7cfb5c9137.
Static analysis only. Three windows, 5,086 bytes. No gate change.

## Question

[RE-004-fees-row-hex](../RE-004-fees-row-hex/) rebuilt the four `user_states` row writers at their exact
extents and left one or two byte pairs open in each. The target skips a key with `cmp byte [named], 0; je`
where the build had `cmp byte [named], 1; jne`. That packet asked which key-serialization inlining order
keeps the target form.

## Answer for the two borrowed writers

Addresses are ELF virtual addresses with exclusive ends.

| Row FDE | Map iterator hint | Raw equal | Placed |
|---|---|---:|---:|
| 0x28b6ee0..0x28b7445 | none | 1263/1381 | 1381/1381 |
| 0x3c1bd60..0x3c1c2c5 | `L1Map::iter` | 1280/1381 | 1381/1381 |

The source text and field model are those of the earlier packet. Only inlining hints change:

- `#[inline]` on `Serializer::serialize_str` and `Serializer::serialize_some` in a scratch copy of
  rmp-serde 1.3.0 changes the `r` guard at +269.
- `#[inline]` on `L1Map::iter` in a scratch copy of the repository map model changes the `m` guard at +493.

Observed: `r` has the zero form in both copies, `m` only in the 0x3c1bd60 copy. Inferred from pass output
of this toolchain: the form follows the block order at instruction selection. When a field value is
inlined as several blocks before ThinLTO, it stays ahead of the key write and the guard compares with zero.
When the value is still one call, jump threading joins it to the next field check, the key write comes
first and the guard compares with one. In this model the value writers of `r`, and of `m` in one copy, were
visible to the row before ThinLTO, and `rmp::encode::write_str` was not. The hints reproduce that
visibility. They are a probe choice and do not show that the original source had such attributes. A
codegen-unit partition can give the same visibility.

## The second sequence writer

0x4196d10..0x4197624 calls the 0x3c1bd60 row. [RE-004-fees-users-seq](../RE-004-fees-users-seq/) compiled the
first copy at 0x220fe90 and reported the second as equal outside its 38 fields without registering it.
Here the 38 operands are decoded from both functions, bound pairwise and placed: 2324/2324, 2182 raw. The
direct caller scan gives 0x3c13960 alone. Every changed callee pair is listed in `offline.log` with both
extents. The two map destructors (39 and 155 bytes) and one integer writer (658 and 626) have different
extents, so this is not a claim that the callees are the same code.

## Controls

`verify.py` re-derives the FDE bounds, decoded operands, direct destinations, key literals, GOT entries and
unwind bytes from the ELF. For the rows it rejects all 22,096 one-bit changes, both one-byte shifts and
each of the 62 destinations moved by one. For the sequence writer it rejects each moved destination and the
first copy's own destinations. Builds without a hint fail at exactly the offsets of the earlier packet.
Each hinted source fails against the other copy at +497 and +498. Writing the key `f` in place of `F` gives
the same code and is rejected by the literal.

## Limits

- The two owned writers stay open. 0x28b6790 and 0x3c1c2d0 are 1,872 bytes. With the `serialize_some` and
  `serialize_str` hints the owned body becomes 1,936 bytes and its frame grows from 0x78 to 0x88 bytes. With only the
  `L1Map::iter` hint the 0x3c1c2d0 body keeps 1,872 bytes and differs at the `r` guard alone.
- Economic field meanings, concrete type names and the original map types are inferences.
- Callee bodies, vtables, runtime bindings and whole-ELF placement are not compared here.

Next step: find the pre-link block order that gives the owned writers a zero guard on `r` without the
larger frame.

## Reproduce

Repository root, Linux x86-64, Python 3.12 with Capstone 5.0.7 and pyelftools 0.33, rustc 1.95.0
(LLVM 22.1.2). `verify.py` needs no compiler. No captured code runs.

```sh
set -eo pipefail
p=research/work-items/RE-004-i3913-fees-row-prelink-inline
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" | diff -u "$p/build.log" -   # optional rebuild, work/fees-row-prelink
python3 -B "$p/verify.py" --write               # regenerates records.json and bodies.bin
```

The build uses the locked RE-004-node115-token-info-writers workspace offline. New text is MIT.
