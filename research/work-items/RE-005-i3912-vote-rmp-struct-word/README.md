# RE-005 #3912 · The MessagePack struct writer for lowerBound and m

Component action-wire, dependency vendored-crates. Linux x86-64 hl-node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 8310eb9258. Static only.

## Evidence

RE-010-alt-action-serializers withdrew 0x45a7400 after none of its
13 layouts emitted the archived candidate. Can a current build explain
the word, key and result arguments at the actual callers?

ELF VAs. FDE 0x12b41a0 covers [0x45a7400, 0x45a752c), 300 bytes.
Scanning .text for E8 rel32 destinations gives exactly two sites.
The saved instruction spans in census.json show these calls.

| Site | Caller | Key in rdx, length in ecx | Word in r8 |
|---|---|---|---|
| 0x45a273d | 0x45a25c0 | lowerBound, 10 | [rbp] |
| 0x46b9137 | 0x46b8da0 | m, 1 | [r14+32] |

0x469c820 loads RawMarginTable, advances the input by 24 and calls
0x45a25c0 with UnvalidatedCollection at 0x469c9fa. The first caller
loads RawMarginTier. In the other path, the owned and named VoteGlobalAction
writers identified in RE-005-i3912-vote-global-n both select F and
call 0x4674750. Its call at 0x467476a reaches the second caller, which
loads GasAuctionChangeParams. The search excludes indirect calls and
does not establish complete caller coverage.

The writer takes a result pointer in rdi and the field vector in rsi.
It allocates 64 bytes and stores tag 4 with the word at +8. The outer
value has tag 19 and the eleven-byte literal Unvalidated at 0x7db279.
Length equal to capacity triggers growth. The index scales by 80.
On success it stores 0x8000000000000004 through the result pointer.
These are internal Content and Result representations.

## Implementation and comparison

Reuse the independent Rust driver from RE-005-i3912-vote-buffered-words
at 084e88556c. Its MessagePack profile supplies two struct fields of
type Unvalidated<u64>. The symbol is serde 1.0.229 Content
SerializeStruct::serialize_field. This explains the two struct sites
more specifically than the archived struct-variant label. The prior
packet registers only the JSON struct and two struct-variant writers.
Extra driver callers and its plain u8 max_leverage are stand-ins outside
this comparison. No enclosing struct or enum identity is inferred.

Both clean builds reproduce the same object bytes and records. One
window, 266/300 raw equal, 264/264 equal outside the nine four-byte
object RELA operands. PC32, GOTPCREL and PLT32 addends are -4.
The linked body also passes. The replay checks the literal, call slots,
drop targets and _Unwind_Resume PLT import. CFI agrees excluding the
personality displacement, CIE distance, initial PC and LSDA pointer.
All 37 LSDA bytes at 0x3437d4 agree. No vtable calls observed.

The JSON control uses 285 bytes. Short and extended bodies fail.
A one-bit mutation at every byte fails outside the mask and changes
the resolved destination within it. See offline.log and census.json.

## Reproduce

From the repository root, Linux x86-64, cached locked dependencies,
fresh output directories. The previous packet's build.sh pins Rust
1.95.0, ThinLTO, one driver codegen unit, opt-level 1 and argpromotion,
with its local serde inlining controls. No recovered binaries run.
Hashes and versions appear in offline.log.

```sh
d=research/work-items/RE-005-i3912-vote-rmp-struct-word
prev=research/work-items/RE-005-i3912-vote-buffered-words
unset CARGO_TARGET_DIR
bash "$prev/build.sh" work/l74/a
bash "$prev/build.sh" work/l74/b
python3 -B "$d/census.py" --builds work/l74/a work/l74/b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial recording adds --write to the two-build command, followed by
`python3 -B "$d/register.py"` and `make catalogue`.

## Limits

Allocation, growth, Content drop and personality lengths differ
(target/build 194/178, 100/94, 1005/1079 and 1439/1424). Allocation
error and cleanup panic match outside relocations. Final placement,
helper closure and the component identity gate remain open. No first-party
credit. Next check whether the tier loop can preserve the +8 leverage
load after the lowerBound call in both 0x45a25c0 and 0x459f900.
