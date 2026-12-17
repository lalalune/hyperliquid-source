# RE-001 · Integrating #115 lock, scheduling, certificate and execution comparisons

The candidate is #11149 at `aa3f809232a9bc21b84802f8733004e7b913e34c`.
The base for the [selection](selection.log) and [recheck](recheck.log) is
`ef0b040e7639f345863a3e7af4636e955341c68f`. Target Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

[The selected windows](windows.tsv) add 99 new addresses and resolve
four previously unequal lengths. Fourteen existing comparisons have
equal or greater raw agreement. They keep their existing evidence and
ownership. Five of those were registered after the first [scheduler
review](../../RE-001-node115-foundation-scheduled/integration/README.md).

| Scope | Bytes |
| --- | ---: |
| Foundation | 158,033 |
| Consensus | 7,813 |
| ABCI | 372 |
| Serialization | 89 |
| Dependencies | 2,210 |
| Total | 168,517 |

147,846 bytes agree directly. All 146,666 bytes outside the specified
relocation fields and linker rewrites agree. Every selected section
has the same length as its authenticated target FDE. The consensus
candidates at `0x51ff790`, `0x542d2c0`, `0x5200190` and `0x542d860`
were each 18 bytes shorter in the prior build. Their complete prior
records and raw compiler output remain available through `prior_candidate`.
The stored source and target digests allow comparison after later placements.

Replay the [lock probes](../../RE-001-node115-foundation-lock-snapshot/integration/README.md),
[certificate writers](../../RE-008-node115-consensus-tree-writers/README.md),
[reader controls](../../RE-008-node115-consensus-attachment-reader/README.md),
[heartbeat](../../RE-008-node115-consensus-heartbeat-rows/README.md),
[scheduled launch](../../RE-001-node115-foundation-scheduled/README.md) and
[execution helpers](../../RE-009-node115-abci-execution-edges/integration/README.md).
The TSV supplies the original per-row records for all other paths.
Run the [checks](recheck.log) from the repository root with the pinned
inputs. The manifest counts in this prepublication log predate this
summary and concurrent additions. No captured executable ran. Helper
identity, payload types and whole-module coverage remain incomplete.
