# RE-005 heartbeat snapshot wire decoder

Serialization, issue #3907. Linux x86-64 node #115 only, 105,896,032 bytes,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `981b407a76`. Static ELF reads and compilation only. The target,
visor and the comparison probe are never run.

## Wire order

The [earlier option packet](../RE-008-node115-consensus-bincode-decode-and-staking-byte-matches/)
identified the outer type. [Static checks](verify.py) follow its call
at `0x232b276` into `0x2702800`, then the prefix decoder `0x2cf04a0`.
The [fork](../../../src/bincode-fork/src/de/heartbeat.rs) implements
`HeartbeatSnapshot::decode_optional` for the whole field. Direct
`Decode` on the snapshot starts after the caller's present tag.

| Order | Wire field | Lower-address evidence |
| --- | --- | --- |
| 1 | Optional snapshot | `0x232b210` names the field at `0x5eb0c5` |
| 2 | Optional validator stakes | `0x2cf0540` calls `0x2707930`, diagnostic at `0x5eb108` |
| 2a | If present, counted map then counted set | `0x2707945` calls `0x2dd27c0`, then `0x27079a7` calls `0x232b4e0` |
| 3 | Independent optional set | `0x2cf064f` calls `0x232b4e0`, diagnostic at `0x5eb150` |
| 4 | Counted trailing map | `0x27028be` calls `0x232cb60`, then `0x2702909` calls `0x2db0090` |

All three names and the inclusive range 0 through 1 are checked.
A missing option has no payload. An absent outer option ends the record.
For a present snapshot both inner tags precede an unconditional final
map. Failure after the first payload reaches `0x2e064e0` for cleanup.

The two map paths pass `0x29356c0` to distinct vector readers,
`0x232d520` and `0x232cb60`. Both reserve 32 bytes per row against
the limit. Each row reads a 20-byte key then a u64. The set reader
reserves 20 bytes per key. The fork uses the standard configuration.
The scalar values have no assigned semantic units.

Both map builders call `0x26c6ef0` on short sortable inputs, with
separate longer sort slots recorded as external boundaries. Both call
`0x2318720` before comparing the distinct count to 64. Up to 64 keys go
through the deque path at `0x24ce380`. Larger maps use the two separate
tree builders. The [row source](harness/rows.rs) uses stable key order
and swaps the later matching row into the retained position. A final key
byte can distinguish otherwise equal addresses.

## Scope of comparison

[Records](records.json) pin 14 FDEs, selected call and data references,
the sort and unwind slots and two unmodified compiler outputs.
The [probe](harness/probe.rs) uses rustc 1.95.0, edition 2021, ThinLTO,
two CGUs, opt-level 3, checked overflow and tikv-jemallocator 0.6.0.
The row source is a snapshot of the fork's implementation. The last-wins
helper is 312/312 raw equal at `0x2318720`, including the two comparisons
of 16 and four key bytes and the 32-byte swaps. No relocations, calls,
literal references, vtables or LSDA occur in this leaf. The CIE and CFA
program agree. The first-wins control is 226 bytes.

The existing `node115-fp-consensus-2318720` registration remains with
consensus. No new window or gate credit. Exploratory layout builds of
the prefix reached 741 bytes but differed in store order. Neither that
function nor its 856-byte caller has an identity result here. Dynamic
allocation failure, the implementations behind the external sort slots,
unwind behavior of the parents and consensus policy remain outside this
comparison. The [crate tests](../../../src/bincode-fork/tests/heartbeat.rs)
check option diagnostics, duplicate handling, the cutoff, truncation,
limit precedence, count overflow and a preserved suffix.

## Offline checks

Use the locked Cargo cache and a C toolchain.

```sh
p=research/work-items/RE-005-ser-a-heartbeat
python3 -B "$p/verify.py" --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_serialization_a_heartbeat_115
cargo +1.95.0 test --offline --locked --manifest-path src/bincode-fork/Cargo.toml
python3 tools/byte_window_overlaps.py
```
