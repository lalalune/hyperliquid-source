# RE-012 #3921 Info API position table binding

Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 95950ebcfe592b09d946fbbabd4d03293a21053c. Previously tier.rs
required an already chosen table. MIT src/node115-position-integer/tier_binding.rs
now obtains it from the raw position key and stable metadata snapshot.

## Reproduce

From root run
`python3 research/work-items/RE-012-position-integer-115/tier-binding/check.py`
and compare stdout with offline.log. Direct rustc edition 2021, local
rlibs only, no lock changes. Tool versions, input hashes, readelf -wf
and -rW records, GNU objdump -dw -Mintel ELF VA excerpts and results
are in the log. Only synthetic independent Rust runs.

## Evidence

RCX is preserved in R13 (saved and restored across grouped selection).
At 0x2c801f6 position +56 supplies the unsigned key. RDI points to
stack +192. Slot 0x64e6dc0 resolves the call to the full selector FDE
[0x3c43150,0x3c432f4). Its third word at stack +208 is the only
selector output consumed by 0x2c80232 for 0x3cd80d0 at 0x2c80266.

Below 50 the descriptor is global base 0x64fb8f0 + key*32 after the
guard. Otherwise the outer tree compares keys at +712 with count +758
and edges +760. A hit uses value base node + slot*64. Flat search
(../tier-ring-search) selects base allocation + physical*72 + 8.
Both return base +24 as the descriptor pointer. Hence words 3 through
6 of the eight-word payload, including for a wrapped row. A lookup
miss instead reaches diagnostic 0x3c432e7.

In the range wrapper MIN at +0 uses root +8 and height +16. Null
root gives empty edges. Otherwise the flat form uses capacity +0,
allocation +8, head +16, length +24 and stride 40. See ../tier for
the prefix and final byte. Empty yields 50 at 0x2c802d3, preserved
to output +136 on normal completion.

## Implementation and comparison

The oracle projects unique fixture IDs and three thresholds directly,
independent of layouts and searches. 56160/56160 cases agree at each
optimization level. Covers global ready and initialization stops, outer
tree and 23 ring shifts, unsigned maximum, inner leaves and wrapped
rows, empty forms, host rejection of invalid capacity, head, length
and tree token, and signed minimum size. Seven compiled mutations
all differ (counts in log). No source byte comparison or masks here.

## Results and limitations

Outer trees are logical maps. Inner trees are supplied validated by
(root,height). Tokens replace addresses. Valid sorted storage, stable
selection, successful intervening calls and final asset checks are
premises. Global contents are synthetic. No lazy initializer, diagnostic
effects, native snapshot acquisition, wire response, registration or
gate claimed. Next bind the trailing asset checks and name copy.
