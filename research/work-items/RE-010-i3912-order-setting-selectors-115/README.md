# RE-010 #3912 · TWAP and trailing stop selectors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b9e1f08c4c0. Static ELF and offline compiler objects only.

## Which type uses each copy?

The [R1 review](../RE-001-node115-ownership-rules/answers-round-3.tsv)
proposed 16 moves from vendored crates. Each body uses the same ordered
array of keys e, n, t, m. Each compiler array occupies 64 bytes with four
string pointers and lengths. A string after the array is outside its extent.

[The replay](verify.py) follows the kkk and mmm slots of the
[JSON dispatchers](../RE-010-i3912-vote-json-dispatch-115/) to the
744-byte and [805-byte](../RE-010-i3912-json-settings-805-115/) readers.
Calls at +0x8a reach four distinct UnitVariantAccess bodies. The +0xe9
edges converge on 0x1defb40 and 0x3f7b020, one shared VariantAccess
per pair of readers.

Five buffered parents each yield two paths. The verifier reads the
relative jump slots at indices 104 and 106, checks the result tags
124 (TwapSettings) and 126 (TrailingStopSettings), and follows four
direct calls per slot. In particular, 0x5350ba0 reaches 0x567f880
through 0x534e360 for kkk and 0x5681f90 through 0x5355e10 for mmm.
That resolves the two ambiguous buffered entries in the review.
[The log](offline.log) lists the intermediate addresses.

## Comparison and limits

The [two census builds](../RE-010-i3912-validator-signer-parents-115/build.sh)
use Rust 1.95.0 ThinLTO, serde 1.0.229 and serde_json 1.0.152 with
remapped paths. The independent rebuilds reproduce the archived object
records after build-local symbol and CIE distance normalization. The
verifier checks the earlier census code hashes and field layouts.
The 8,834 fixed bytes and 372 four-byte fields give 10,322 equal bytes
at the observed destinations. All 16 unwind comparisons are equal.
The comparison includes 646 jump slots and 34 method references.
Changing any one addend or exchanging the first two names fails.
The placed code and unwind checks use no masks. The two shared bodies
already had equal bytes. The other 14 had outstanding fields.
The registry retains all previous candidates.

Of 218 function operands, 176 match on extent, fixed code and unwind.
The 12 parse_str and peek_error references have different helper lengths.
The other 30 are allocator and unwind references. SliceRead yields the
same six JSON bodies as StrRead and adds no credit. Reader identity,
complete helper equality, independent link placement and whole-program
equivalence remain open. No gate changes.

## Replay from the repository root

~~~sh
p=research/work-items/RE-010-i3912-order-setting-selectors-115
builder=research/work-items/RE-010-i3912-validator-signer-parents-115/build.sh
python3 -B "$p/verify.py" | diff - "$p/offline.log"
d=$(mktemp -d work/order-selectors.XXXXXXXX)
bash "$builder" "$d/one"
bash "$builder" "$d/two"
python3 -B "$p/verify.py" "$d/one" "$d/two" | diff - "$p/offline.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
~~~
