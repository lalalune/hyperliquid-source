# Consensus peer payload conversion on node #115

RE-008, #3926. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The node is read as data. No peer connections or captured execution.

## Scope

The [earlier response replay](../RE-012-i3911-peer-response-conversion/README.md)
established the response checks and the [generic net-utils model](../../../src/net-utils/src/tcp/peer_response.rs).
The [binary inventory](../RE-008-node115-consensus-binary-inventory/README.md)
assigns the payload conversion to consensus. This comparison specializes
the model to a 376-byte signed payload using the layouts from the
[committed pair](../RE-008-i3926-commit-pair/README.md). It does not
change net-utils or the runtime.

At 0x59f89ca the caller uses slot 0x64ebb80. The callee at
0x4fae2f0..0x4faea70 consumes 400-byte rows. The Rust layout tests
check all three parent-link offsets (104, 96 and 240). The quorum
variant reads the round from its certificate. Both timeout forms use
the timeout round. The output spans 432 bytes with the transaction
vector at +376 and the identifier at +400. The vector comes from
the [earlier zip collector](../RE-008-node115-consensus-row-collects/README.md).

## Reproduction and control

The full Rust symbol matches 1,807 bytes raw and all 1,800 outside
30 compiler operands. The two Vec drop specializations have distinct
symbols. The verifier checks that distinction even though the readable
names agree. Binding the fields to the observed call targets and slots
gives 1,920/1,920 bytes. The unwind record agrees including all 19
exception entries. The registry preserves the original object bytes.

The concrete Rust loop tests the input bounds explicitly and computes
the transaction slice before testing the floor. The output type declares
its identifier before its transaction vector. Rust still places the
vector first in memory. Reversing these two declarations leaves the
extent, compiler fields and unwind unchanged but changes 48 bytes at
offsets +1182 through +1240 in the output stores.

The compiler probe uses five codegen units and builds the types crate
first so that the vector growth and Arc release calls can use their
shared slots. The no-op final linker keeps unlinked objects only. This
is target-assisted placement. The source spelling, complete dependency
bodies and independent link order are outside this claim.

## Behavioral limits

The payload identifier at 0x57e8d40 is an external dependency. The
stand-in returns a repeated fixture byte supplied through the synthetic
proposer field. It has no production meaning. The transaction check uses
the repository's vendored tiny-keccak library. No signing is performed.

The test imports the case definitions from [replay_115.rs](../../../src/net-utils/src/tcp/peer_response/replay_115.rs)
and compares 24 cases to [vectors.tsv](../RE-012-i3911-peer-response-conversion/vectors.tsv).
It checks outcome, length, capacity, source positions, number of identifier
calls, paired objects and retained strong counts. The scripted drop
column is excluded. The two remaining cases, `none_first` and
`none_second`, require an absent item. They stay with the earlier
optional-entry replay. The concrete Vec element type does not represent
such an input. The node branch at 0x4fae40a is checked as code, without
constructing an invalid Rust value. No acceptance gate is requested.

Use Rust 1.95.0, its Linux x86-64 target, a host linker and Python 3.12.

```sh
p=research/work-items/RE-008-i3926-peer-conversion
python3 -B "$p/verify.py" --rebuild --test-model
python3 -B -m unittest discover -s tests -p test_consensus_peer_conversion_115.py
```
