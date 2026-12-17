# RE-012 · #3927 · Which proposer lookups touch the batch's stake history?

Component `node-runtime`, application boundary in `src/hl-node/src/gossip.rs`
and `src/hl-node/tests/gossip_batch.rs`. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Compared PR 11149 head `aa3f809232a9bc21b84802f8733004e7b913e34c`
(first parent `3c116160eea0b2560bde5224d4a9bf564ead5d79`) by git show.
The snapshot's execution adapter depends on a runtime proposer type absent
from main. Main already implements weighted selection and a standalone
schedule with its own stake snapshots. This callback supplies the missing
shared history directly from NvExecution. No PR code ran.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) records ELF VAs, raw instructions
and RELATIVE slots. The batch call at 0x4faddcf reaches 0x57e8970, then
0x57e8bbd calls block rules through 0x64e64c0. At 0x59d6c21 the selector
gets the history query in RCX. At 0x595cb41 it saves that value separately
from the selection round in RDX. Both calls at 0x595cb67 and 0x595cbb5
reload the same state and query. The first non-0x2e result branches to
0x595cbfd before the second call. Both helpers return 0x28 on missing history.

The two lock increments at 0x595c435 and 0x595e652 address the same +0x68
counter. Both compare against the larger of saturating stake base + 2000
and execution + 201. The first search uses its own base at +0x48.
Thus for zero bases and execution, query 2000 warns once if jailed history
is missing and twice if the stake search runs. These are increments inside
proposer selection only. We use the existing consensus query and selection
helpers and model the counter value under the stream lock. See also
[the selection analysis](../../RE-008-proposer-selection-115/).

Test results: [before.log](before.log) records the standalone provider and
original retained fixture at the initial main revision. Both missing cases
left the counter at zero. [offline.log](offline.log) repeats that control
and shows 1 and 2 for the borrowed provider. Both offline tests passed on
main `a2d601cf1a5493c57af7f49c70a6a1e70cc778fc` plus the hashed files.
Controls cover 1999/2000, a shifted jailed base, wrap, a wrapped stake map,
invalid ring bounds and the existing invalid signer preceding proposer lookup.

Runtime logs: [raw offline check](offline.log). From the repository root
with the verified artifact, GNU binutils, Rust and a fresh work/i3927 directory:

```sh
make fde-index
p=research/work-items/RE-012-node115-gossip-client-batch/execution-schedule
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script builds the two named tests offline and links before.rs against
the unchanged standalone provider. The original fixture alone used the same
Cargo command with only retained_batch_requires_the_local_stake_set_and_authentic_signature
after --exact. FDE starts guide decoding. Only selected instructions were
reviewed. No target execution, network, byte comparison, masks or gate change.
The callback is opt-in. Production snapshot ingestion, atomic logging and
successful signed batch publication remain open. Next check a public valid
fixture that reaches proposer selection through the signed front end.
