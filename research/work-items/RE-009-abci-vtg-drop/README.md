# RE-009 #3923 · Slot 32 key cleanup at 0x4df9000

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 3e98495f63, all addresses original ELF VAs. Can the 240-byte
value P in the [slot 32 variant study](../RE-009-node115-vtg-p-variants/README.md)
be matched to a compiled vote destructor, including its dispatch data and
immediate helpers? Two rust-core dependency windows allocated to abci.
No first-party or gate credit.

## Observations

The [record visitor](../RE-009-abci-tracker-option-visitors/README.md)
calls 0x532e630 at 0x534ba1c. At 0x532e6ec and 0x532e709 the latter calls
through 0x64e69c8 and 0x64e69d0. The destinations 0x47194f0 and 0x4719570
are also the create and visit entries of descriptor 0x649c858. Its drop
entry is 0x4df9000, size 240 and alignment eight. These are RELATIVE
relocations. The zero words in the file alone do not give destinations.

FDE 0x12ffc10 covers [0x4df9000, 0x4df9352). The first qword minus 20
selects a signed dword at 0x915684, with unsigned underflow taking slot 77.
At 0x4df9018 indices over 109 branch to the return at +797. The visitor
has 114 slots. Cleanup needs only 110. Tags 0 and 19 select +423, as does
97. Tag 20 selects +46, 129 selects +250 and 130 through 133 take the
return. The 134 test checks only branch arithmetic. It does not construct
an invalid value. Slot 89 calls 0x4df1b70 on +56 and jumps to 0x4df1500
on +88. LSDA 0x37b520 covers the first call at +335 with a landing pad at
+821 that calls the same second helper. The cleanup call at +831 has
a landing pad at +844.

## Implementation and comparison

[key.rs](key.rs) uses the MIT [ordering types](../RE-001-node115-alt-vote-ordering/src/action.rs)
and [hybrid map](../RE-001-node115-alt-vote-maps/src/l1_map.rs). In a
scratch copy the U_, V_ and W_ maps use UnvalidatedString for both keys
and values, following src/node115-alt-trading-action-deserialize/src/vote_global.rs.
Retaining consuming iterator steps exposes the library tree traversals.
The compiler retains separate drops for the optional fields, validator
profile and settlement map. These are build choices. The bytes support
the VoteGlobalAction interpretation but do not recover original Rust
names or prove decoding behavior.

Two builds agree on the object bytes, references, tables and frame
comparisons. [census.json](census.json) contains the full comparison
records and [bodies.bin](bodies.bin) the original post-LTO root and optional field STT_FUNCs.
The root is the only match among equal-size target FDEs.

| Scope | Raw | Outside fields | Four-byte fields |
|---|---:|---:|---:|
| 0x4df9000 |733/850|722/722|32|
| 22 direct Rust callees, controls only |5260/5738|5226/5226|128|

The root masks one PC32, 24 PLT32 and seven GOTPCREL displacements,
all addend -4. The two uses of 0x4df1500 share one symbol. The 22
distinct Rust callees all match in this same build. They already have
registry entries. The verifier checks the _Unwind_Resume import,
allocator and panic slots, and re-encodes every relative reference
at the observed target addresses. Placement reproduces the bytes given
these bindings. The stripped image does not independently supply the
static relocation kinds. Frame comparisons agree after binding
rust_eh_personality to 0x5cad7b0. All 136 PC32 table entries resolve
to instruction boundaries and reproduce the signed words. Besides
the outer 110 these comprise eight at 0x915610, six at 0x915884 and
twelve at 0x915854.

## Variant 94 and its nested vote

The signed word at 0x7d972c + 94 × 4 selects the visitor arm at
0x4719fb1. It advances eight bytes, sets child 134 and loads 0x64940f0
at 0x4719fcc. This descriptor has size 176 and alignment eight. The
option visitor at 0x4513a70 and destructor at 0x46e91d0 both compare
against 0x8000000000000014. The visitor selects the payload descriptor
0x648e990 on inequality. The destructor tail-branches on inequality to
0x46ee610. The present payload descriptor itself names a different
copy at 0x4535cb0. The [map cleanup comparison](../RE-005-node115-wire-high-vote-map-drop/README.md)
documents its different outcome branch.

A separate pair of builds replaces the global key retention with
Option<ValidatorL1VoteAction> and OutcomeDeployOperation. This checks
the exact nested copies without assigning a single symbol two
addresses. It supports the optional vote interpretation of field
0x5e. It leaves the visitor's payload serialization open.

| FDE | Raw | Outside fields | Table |
|---|---:|---:|---|
| 0x46e91d0..0x46e91e4 |18/20|16/16|none|
| 0x46ee610..0x46ee662 |70/82|70/70|6 words at 0x7d8c04|
| 0x46edf20..0x46ee3c5 |1030/1189|1025/1025|12 words at 0x7d8bd4|

Only the first row is new. All three frames agree. The first row
is unique in the equal-size FDE census. Its PLT32 displacement at
+15 has addend -4. Substituting the outer build's 0x4dfaa10 vote
passes masking and fails placement, as do the 20 single-byte bit
flips under the placement check. Further calls from 0x46edf20 are
recorded as addresses only. Together the two new targets total
751/870 raw and 738/738 outside 33 fields.

## Controls and remaining gaps

- Swapping E_ and F_ payloads leaves all 850 object bytes identical.
  Only table entries 4 and 5 exchange destinations. A text-only test
  would accept the wrong dispatch.
- The original Text maps pass the outer code and table comparisons but
  require one compiled deque symbol at both 0x585af80 and 0x585c2e0.
  The wrapped maps remove this conflict. Five second-level targets
  still have multiple source symbols. The final folding is unresolved.
- Omitting the optional duration destructor produces 819 bytes. Every
  single-position low-bit mutation of the root fails placement. Swapping
  the first two Rust destinations passes masking but fails placement.
- Among the helpers' own Rust calls, 24 sites match outside fields and
  15 sites reach eight differing dying_next functions. Four have equal
  sizes but different code. Two are 850 vs 834 bytes and two 958 vs 938.
  Separate registry entries do not establish a single linked build.
  Transitive code and data, final link layout, vtable production and
  whole-ELF identity remain open. Next compare the null-child branch
  layout of the two 938-byte versions at 0x51e7c70.

## Reproduce

From repository root on Linux x86-64 with repository Python dependencies,
the locked offline allocator build from src/node115-risk-spot-keyed-refresh
and rustc 1.95.0, edition 2024, opt-level 3, overflow checks, PIE,
eight codegen units and ThinLTO. The [verifier](verify.py) uses the
[pool comparator](../RE-009-abci-pool-tree/verify.py). Linking is
disabled. Neither captured binary runs. See [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-vtg-drop
rustfmt +1.95.0 --edition 2024 --config skip_children=true --check "$d/key.rs"
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/vtg-replay147.log
cmp "$d/offline.log" work/vtg-replay147.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_register_census_delta tests.test_abci_vtable_census_115
objdump -d -Mintel --start-address=0x4df9000 --stop-address=0x4df9352 artifacts/node/115/hl-node
```

Use --write to regenerate the saved records. 0x4df9000 is registered in `research/byte-windows/abci-keys-rows-clones.json`. The 20-byte window
0x46e91d0 has since been registered as `node115-i11389-option-vote-drop-46e91d0`, so the
row measured here stays evidence only.
