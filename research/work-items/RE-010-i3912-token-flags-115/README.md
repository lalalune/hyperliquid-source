# RE-010 #3912 · Token flags in the global vote executors

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 911a0560a9c. Static analysis only. The captured node was never run.

## Which check gates the set update?

[paths.py](paths.py) follows the ww and xx writers at 0x28ec162 and
0x28ec67c, native words 90 and 91. Each pair of signed dispatch entries
selects a common 963-byte validator. Both failures use the same return
path within an executor. The success paths separate before any set update.

| Executor | ww | xx | Validator | ww consumer | xx consumer |
| --- | --- | --- | --- | --- | --- |
| 0x28cd7a0 | 0x28cdbcd | 0x28ce35d | 0x28faf90 | 0x2bedcb0 | 0x44da4f0 |
| 0x538cd30 | 0x538d159 | 0x538d8ed | 0x53c3c00 | 0x54c8980 | 0x44da4f0 |
| 0x5397b50 | 0x5397f79 | 0x539870d | 0x53c3830 | 0x54c8710 | 0x44da4f0 |

Each validator reads the length at map +0x18 first. At least 11 entries
returns 0x158 and writes the length at output +0x20 after dropping the map.
The Rust rejection API exposes only the ordinary first detail at +8,
so the length is recorded here only. The two map forms are a ring of
16-byte entries and a tree. Both pass the owner pointer through the
iterator at +0x48. The [collector](../RE-001-node115-checked-bool-collect/README.md)
checks every key against owner +0xb8. The first key at or above that
unsigned bound sets the residual tag 0xfa and the key at +8.

In all copies, only successful collection reaches the two reserved-key
checks. The ring searches for the zero qword at 0x459348, then for
owner +0x88 if the tag at +0x80 is 1. The tree paths use the same keys.
Presence of either key returns 0xfa without setting a detail. Both
checks apply even to a false flag. Success returns 0x1a2. The +0xb8
bound and +0x80 option match the token count and special token used by
vote W in the [exchange](../../../src/exchange/src/global_actions.rs).

The xx branch passes owner +0x3d0 and the validated map to the
[set merge](../RE-010-node115-vote-global-slots-and-index-flags/README.md)
through the dynamic relocation at 0x64e6af8. True inserts, false removes,
and omitted tokens keep their membership. [Tests](../../../src/exchange/tests/global_token_flags_115.rs)
exercise repeated merges, the 10/11 limit, conflicts between the three
checks, both flags, an empty token table and unchanged state on errors.
The implementation accepts rows as presented by the wire type. The
target observations concern populated native maps. Handling of duplicate
or unsorted keys before map construction is outside this comparison.

## Comparison and limits

The [compiled iterator](../RE-017-i3924-checked-bool-shunt-next/records.json)
agrees on 208 of 208 fixed bytes for 0x2707850 and 0x4fea5c0.
The excluded PLT32 fields start at offsets 118, 171 and 216, four bytes
each. The [offline log](offline.log) retains every raw difference and the
actual call destinations. The tree and residual drop destinations differ
between copies. No relocation is filled and no duplicate window is claimed.

An exploratory Rust rebuild of the whole validator produced 1,327 bytes,
then 1,093 with collection out of line and 1,107 with an input wrapper
and a separate binary search. All exceed 963. None supplies a matching
body. These diagnostics are outside the reproduced checks. The ww arm
has [additional token and market checks](../RE-004-i3908-b16-token-flag-maps/README.md)
and a further refresh call. It remains unsupported here. No complete
executor, unwind, linked image or identity claim follows.

## Reproduction

Compiler warnings and local paths are omitted from the test log.

```sh
p=research/work-items/RE-010-i3912-token-flags-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/paths.py"
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline \
  --test global_token_flags_115 --test global_outcome_constants_115 --test global_vote_fields_115 \
  --test global_auction_115 --test global_main_dex_115 --test global_actions --test funding \
  --test risk_step_whole_115 --test cap_markets_vote_115
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
```
