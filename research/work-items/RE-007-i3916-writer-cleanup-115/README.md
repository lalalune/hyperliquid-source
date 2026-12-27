# RE-007 #3916 · Which bytes and allocations survive a failed table write?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `risk`. Reference 911a0560a9c78be3729229187cec925d156ca152.
Addresses below are ELF virtual addresses. The capture is read as data.

## Result

[The control-flow comparison](../RE-007-i3916-risk-table-writer-cfg/README.md)
found two error paths with different block order. The
[collector replay](../RE-007-risk-rmp-115/README.md) traced the call chain
and tested the Rust source. This check follows **both instruction streams**
from writer entry through return, including the different branches and
the sized frees. All 1,296 pairs agree on result, output prefix, output
capacity and the ordered allocation, reallocation and release events.
Each run also checks that the input table, description and tier storage
are unchanged and that only the growing output allocation can remain.

| Writer | Sequence helper | Complete outputs | Simulated field errors |
| --- | --- | ---: | ---: |
| 0x274e900..0x274edef | 0x224a250 | 108 | 324 |
| 0x38b60e0..0x38b65cf | 0x4143450 | 108 | 324 |
| 0x4d71b30..0x4d7201f | 0x52d0cb0 | 108 | 324 |

The [fixture](cases.tsv) contains 18 wire examples. Each uses a contiguous
queue, a queue starting in the last slot, and a tree, with either a fresh
output vector or 8,192 bytes of spare capacity. Empty and single-row queues
need no physical split. A tree above eleven entries uses two leaves and
one separator. The 15/16 boundary changes the array header. Descriptions
exercise UTF-8 and the 31/32 and 255/256 byte boundaries. Tier keys,
deductions and collateral IDs include unsigned integer width transitions
through the maximum u64. The verifier derives each expected MessagePack
field independently using the type markers and big-endian widths.

## Return and cleanup

With S = 2^63, the success discriminator is S + 4. Only that word is
compared on success. For failure, the harness supplies opaque error payloads
at exactly one writer call. These are forced returns, not observations
of real allocator failures. It checks all three returned words.

| Call opcode offset | Injected failure | Result words |
| ---: | --- | --- |
| +515 | description | S, 1, 0x1234 |
| +628 | margin tiers | S + 1, 0x5678, 0x9abc |
| +742 | collateral token | S, 1, 0xdef0 |

Each failed value leaves its key in named mode. In positional mode the
previous value ends the prefix. The last call must be intercepted by
**site**, since the integer helper also writes numbers inside a tier.
The three `_at` fields count the bytes before each value. The 1,263-byte
node writers free the description and the collected tiers through operands
+803 and +834. The compiler uses +827 and +858. In particular, the tier
error at +859 in the node and +795 in Rust copies the last payload word
before taking the cleanup path. The zero-capacity cases skip the
corresponding release. Each sized free must refer to a live allocation
of exactly that size and use flags zero.

## What is supplied

[verify.py](verify.py) checks the three prior binding records against the
pinned input and reads the unplaced compiler section from
[the earlier builds](../RE-007-i3916-margin-table-writer-lower/README.md).
The compiler body SHA-256 is
`f0467b3a4810b391face3cbc4389ac49ed89c5987c029200c3e61b1b107d3425`.
It gets a separate address in the interpreter. Only its own 26 zero
relocation fields are filled, with its original offsets and addends.
The token key is a local literal. Helper destinations come from the
corresponding prior record. Both sides use those same modeled node
helpers, including the collector at 0x3d70fd0. The existing
[interpreter setup](../RE-004-i3908-spot-amount-text-to-units/emulate.py)
supplies libc. The allocation model issues fresh addresses, tracks
ownership and copies the preserved bytes on growth. The interpreter
never launches the node or the probe binary.

The Rust integration test separately checks the reconstruction library.
It compares 108 ordinary writes and 162 stops at the three value
boundaries. The stopping sink is a distinct generic writer. An ordinary
Rust Vec cannot itself fail with a broken pipe. The test also checks
that the input stays unchanged and the sink is never used after rejection.

## Reproduce

From the repository root with Python 3.12, Rust 1.95.0, cached dependencies
and the read-only node fixture, run offline on Linux x86-64.

```sh
p=research/work-items/RE-007-i3916-writer-cleanup-115
sha256sum -c "$p/MANIFEST.sha256"
unshare -Urn python3 -B "$p/verify.py"
unshare -Urn cargo +1.95.0 test --offline --locked --message-format short \
  --manifest-path src/node115-risk-margin-table-serde/Cargo.toml \
  --no-default-features --lib --test vec_writer_115
```

The library tests do not require the allocator probe binary. The test uses
the default system allocator. For each writer pair eight controls on
each side perturb the four description release decisions, tier release,
deallocation size, copied error word and field name. Two local Rust
controls independently replaced the deduction with the lower bound and
the collateral token with zero. Both failed the new test before restoration.
See [offline.log](offline.log).

This is a behavior comparison with shared helpers and target-assisted
relocation. All three registered writers remain unmatched. Only 24
fields align in the original comparison and 93 bytes still differ
outside them. No field mask, window, production implementation or gate
changes. Next determine which source form gives the description failure
the fallthrough block while preserving the unwind offsets.
