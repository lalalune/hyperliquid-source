# RE-010 #3912 · Nil mode and flags in VoteGlobalAction TT

Action-wire on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8cc90088d07. The offline serializer model reads the ELF as data.
No node execution, keys, network calls or state changes.

## Evidence

Change types: non-ui

Proof of change: The old [Setting](../../../src/action-wire/src/user/nested/global.rs)
required a mode and two booleans. The [earlier generator](../RE-005-node115-global-votes/votes.py)
chose mode modulo 3 and flags modulo 2. This left a fourth mode byte
and a third flag byte untested. The first new compact record fails on
the old reader. Its scalar map entry is a five-element array of nils.
All five fields remain on the wire, in order m, n, r, k, c.

The native word 109 uses primary index 89 at table 0x5fc954, giving
0x28eea5f. The writer calls for d, o and s are at 0x28eeb10, 0x28eeb37
and 0x28eeb61. Their setting offsets are 0 in the payload, 24 within
a 72-byte asset row and 8 within a 56-byte [scalar row](../RE-010-i3912-tt-scalar-map-writers-115/).
The setting writer 0x28e1150 passes byte +42 to 0x250fce0 and bytes
+40 and +41 to 0x25124b0. The mode comparison at 0x250fcfe selects
the absent path for 3. The flag comparison at 0x25124cc selects it for
2. The absent arms load buffered tag 0xe, which becomes 0xc0 on the wire.
These bytes also pass through the [conversion](../RE-005-i3912-compiled-46c83b0-115/)
at 0x46c83b0. The executor table at 0x5fc024 uses index 89 for
0x28d0b02, reaching that conversion through slot 0x64e6b40 at 0x28d0b85.

[replay.py](replay.py) covers all 36 combinations independently in
each position using differently ordered inputs. It checks the actual
branches visited by the model and both data modes. The integer n and
text r are absent throughout these cases. The existing global vote
tests cover their present forms. Only explicit nil is established
here. The canonical Rust reader still checks the record length and
rejects integers in place of flags.

Test results: [global_votes.rs](../../../src/action-wire/tests/global_votes.rs)
checks both modes against the [raw bytes](settings.tsv), including
field values and re-encoding. All 120 action-wire tests passed and
the exchange tests compiled with existing warnings. No change to
function ownership, registered windows or progress gates.

Runtime logs: [offline.log](offline.log) includes the initial failure,
the same test after the fix and the final suite results. The separate
701-byte conversion remains unmatched. A ThinLTO rebuild of the prior
candidate with a jemalloc allocator produced 683 bytes.

## Replay from repository root

```sh
p=research/work-items/RE-010-i3912-tt-optional-settings-115
python3 "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline -j2
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
```
