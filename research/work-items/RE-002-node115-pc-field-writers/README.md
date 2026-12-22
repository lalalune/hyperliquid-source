# RE-002 · #11389 · Pc field writers and their unwind records

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This comparison covers four ABCI and two exchange frames for #3923, #3919
and #11364. It supersedes the six partial code rows in the
[earlier probe](../RE-002-node115-deps-pc-serialize/README.md).
The earlier build, masks and negative results remain available there.

## Result

The two compiled writers account for all 2,985 bytes outside the original 66
four-byte displacement fields. The new bodies match 3,023 of 3,249 raw bytes,
up 48. The [object and target records](unwind.json) agree on the address
range length, call frame program, common information record, personality,
exception table and type list using the repository's normalized comparison.
None of these six frames has a language-specific data area.

| Start | Owner | Bytes | Equal raw | Equal outside operands |
| --- | --- | ---: | ---: | ---: |
| `0x2bbb0b0` | ABCI | 403 | 359 | 359 |
| `0x2bbb250` | ABCI | 680 | 636 | 636 |
| `0x537ebf0` | ABCI | 403 | 367 | 359 |
| `0x537e940` | ABCI | 680 | 647 | 636 |
| `0x3694d30` | Exchange | 403 | 367 | 359 |
| `0x3695200` | Exchange | 680 | 647 | 636 |

## Evidence and limitations

The target reads the option tag at offset 0, its payload at 8 and the two
zero-skipped quantities at 16 and 24. The target passes the single-byte keys
`p`, `P` and `c` in that order. [The Rust probe](lib.rs) checks absence by
borrowing the option and writes its present payload directly as an unsigned
integer. This preserves a present zero. The named borrowed and owned writers
are tested for all eight presence combinations and integer width transitions.

The build copies the MIT-licensed [rmp-serde 1.3.0 source](../../../src/node-runtime/vendor/rmp-serde-1.3.0/LICENSE)
to a disposable directory. It adds one `#[inline]` attribute to the serializer's
`serialize_u64` method. With the same probe and the unmodified dependency,
six non-relocation bytes still differ per body. The attribute changes the three
field-name branches to the zero comparison used in #115. This is a sufficient
inlining configuration. Which source attributes, crate boundaries or codegen
units produced that decision in #115 is unknown.

The [comparison](compare.py) reuses the earlier FDE census and field reader,
matches both extracted symbols to their object code and checks the relocation
layout independently with the unwind reader. It requires the same target hashes,
boundaries and masks as before. Each of the eight formerly differing bytes is
flipped separately in each body. Dropping the first relocation is also rejected
for every body. No captured bytes are inserted into compiler output.

The two primary bodies also supply four comparisons against copies with different
call destinations. These comparisons leave those destinations, concrete type
names and whole-program identity unresolved. They add no new code ranges or
component gates.

## Offline replay

Run from the repository root with Linux x86-64, Rust 1.95.0 and the #115
analysis environment. The [log](offline.log) includes two clean builds, the
unmodified dependency control and all 54 corruption checks. The script reuses
the original workspace manifest, lockfile, driver and allocator ABI fixture.
The target ELF is only read as data. Clean builds in different worktrees
produce different 16-digit Rust symbol hashes. Object selection uses both full
names from the current build. Only the two hash suffixes can vary in the
replayed census. The log records the rebuilt names and raw file hashes. The
compiled bodies, relocation records, unwind records and window file must
reproduce byte for byte.

```sh
p=research/work-items/RE-002-node115-pc-field-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py"
bash "$p/build.sh" --with-control
```
