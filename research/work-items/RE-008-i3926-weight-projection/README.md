# Collect adjusted validator weights on node #115

RE-008, issue #3926. Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The artifact is read only as data.

## What the caller supplies

The [earlier arithmetic analysis](../RE-008-proposer-selection-115/PROOF.md)
describes the ordered transformation at `0x5acae30`. The
[consensus inventory](../RE-008-node115-consensus-binary-inventory/README.md)
assigns it to the validator-set function at `0x595cb30`. At `0x595d669`
that function passes the owned iterator at stack offset 0x258 with
references to the membership tree and the deduction at iterator offsets
72 and 80. The vector result starts at stack offset 0x1e8. Its caller
multiplies the length by 32 to find the end.

The Rust model consumes either a deque or a B-tree of 20-byte addresses
and unsigned 64-bit weights. For members it subtracts the deduction with
a floor of zero. For other addresses it triples the weight with a ceiling
of u64::MAX. It retains zero rows and preserves iteration order. The
model covers this transformation only. It does not establish how the
membership set or deduction was chosen.

## Byte comparison

One complete Rust 1.95.0 SpecFromIterNested symbol and the entire node
unwind extent at `0x5acae30..0x5acb4ee` both span 1,726 bytes. The raw
object matches 1,667 bytes. All 1,654 bytes outside 18 compiler fields
match. The observed helper and slot addresses in verify.py give a
1,726-byte match after placement. The unwind record agrees including
11 exception sites. The registry keeps both versions of the code.

This is target-assisted placement. The helper implementations and the
independent link order remain outside this result. No gate changes.

## Reproduction

Use Rust 1.95.0 with the Linux x86-64 target. The allocator shim comes
from RE-010-i3924-ad23-liquidate-handlers. Only the synthetic Rust tests
execute. The comparison build stops at unlinked objects.

```sh
p=research/work-items/RE-008-i3926-weight-projection
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_weight_projection_115.py
```

Changing the multiplier from three to two produces a 1,710-byte symbol.
The synthetic tests cover empty inputs, wrapped storage, saturation at
both ends, preservation of zero rows and a multi-level membership tree.
