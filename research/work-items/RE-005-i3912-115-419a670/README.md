# RE-005 · #3912 · namedOutcomes at 0x419a670

Static action-wire call attribution on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `3a2ab957b183a2955a8848616ff36a956d078d9c`. No coverage or gate request.

## Observation

The registered parent 0x44bfe10 conditionally writes namedOutcomes
(0x7d2d9d), then passes input +96 in r8 and UnvalidatedCollection
(0x7d39d4, 21 bytes) to 0x419a670 at 0x44bffdb. The prior
[encoder probe](../RE-007-i3920-dex-registry-outcome-encoders/)
matched the parent and missed this child, 728 versus 1,062 bytes.
[original.log](original.log) is the unchanged three-line excerpt.

The child FDE at VA 0x1292794 spans [0x419a670,0x419aa96).
The ten-byte _ExtStruct check at 0x419a684 cannot take the expected
tuple rejection here. The child reads pointer/count at +8/+16.
Counts through u32::MAX go to write_array_len at 0x419a709.
The +12 serializer flag permits peeling the first row when present.
The ordinary loop advances 48 and calls write_array_len(2) then
write_str twice at 0x41c6110. Above u32::MAX the allocation at
0x419a84e requests 128 bytes. Buffered rows use 0x92 and two
0x41c6610 write_str calls. The counter checks for overflow after
both writes. The eight static string calls all use the same two
pointer/length positions (+8/+16, +32/+40), including the sentinel
fallback at 0x419a970. Writer failures branch away before advancing.
The writer labels follow the #115 byte catalogue.

## Subtype evidence

The [sibling Rust census](../RE-010-dex-named-outcomes/census.json)
provides v0 symbols and compiler relocation fields. Compare its linked
#115 helper FDEs to the two helpers reached here. All addresses are VAs.

| Rust specialization | Sibling → here | Raw equal | Outside four-byte fields |
|---|---|---:|---:|
| write_array_len with &mut FallibleWriter | 0x25e7940 → 0x3d50270 | 687/713 | 685/685 |
| SerializeSeq::end with &mut FallibleWriter, DefaultConfig | 0x227e2e0 → 0x41acea0 | 418/446 | 414/414 |

End calls the same array writer at +82. Both share the same remapped
growth and reserve destinations. The 15 measured PC-relative fields
are checked individually, including unchanged GOT slots. Replay rejects
XOR-1 at every helper byte after applying the observed destination map.
This compares linked helpers, without predicting linker placement.
The direct string helper independently dereferences the writer at
0x41c620f and returns an error on growth failure at 0x41c641f.

**Inference.** The matching serializer model is rmp-serde 1.3.0
Serializer<&mut FallibleWriter> serializing the newtype
UnvalidatedCollection<Vec<Pair>>, with Pair(String, String).
The independent Rust projections reproduce the vector loads and two
16-byte string views. The previous extra two-string side map requires
96 bytes per row and fails both stride checks. A tuple struct is the
sibling model. Nominal types, configuration variants with identical
code and original generic spellings remain ambiguous. No child body
match, transitive helper closure, runtime test or ELF identity is claimed.
Next compile the sibling pair model in the parent's codegen context and
compare the complete 1,062-byte child.

## Offline replay

From repository root with rustc 1.95.0 (59807616e), Linux x86-64 std,
Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33. Only the new MIT
projection is compiled. No linking, Cargo dependencies or target execution.
The initial text comparison of u32::MAX failed because Capstone prints
-1. Replay now checks the low 32 bits of the decoded immediate.

~~~sh
p=research/work-items/RE-005-i3912-115-419a670
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
t=$(mktemp -d)
for n in 1 2; do
  rustup run 1.95.0 rustc --edition=2021 --crate-type lib --target x86_64-unknown-linux-gnu -O --emit=obj "$p/layout.rs" -o "$t/$n.o"
  python3 -I "$p/replay.py" "$t/$n.o" > "$t/$n.log"
  cmp "$p/offline.log" "$t/$n.log"
done
cmp "$t/1.o" "$t/2.o"
~~~
