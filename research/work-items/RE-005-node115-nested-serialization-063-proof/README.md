# RE-005 #3907 · Shared u64 length reader in two #115 vector decoders

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `b7c77ee10c6e5eb5212efa3bbcd372419c3abc8e`. Non-UI offline proof.
This packet adds the verifier, raw transcript, this account and their manifest.
The candidate updates belong to the two existing consensus rows. No new
membership, registry edits, compiled excerpts, coverage or gate changes.

## Boundary and prior work

The assigned reader/Cargo.toml under src/node115-gossip-rpc-request is
a dependency-free adapter over imported MIT source. The parent manifest
actually selects ../node115-u64-reader-state. Its lib starts with the same
reader lines and adds decode_u64_bytes32. The parent library uses read_u64
twice. The separate probe binary is outside the production-path inference.
The [request proof](../RE-005-node115-gossip-rpc-request/README.md) and
[reader state](../RE-005-node115-u64-reader-state/README.md) establish the
logical mapping. Both payload calls at 0x5aac726 and 0x5aac73e reach
0x5821250. The vector callers below use this same primitive for lengths.
They are separate callers, with no inferred vector payload in the request.

The catalogue already covers both scalar and both four-read FDEs in the
assignment. The [original vector build](../RE-008-i3926-consensus-bincode-vec-decoders-115/README.md)
records target destinations and unlinked object comparisons. The new result
predicts individual fields from disjoint evidence and tests those predictions
against the two intact FDEs. The pinned Rust 1.95.0 x86_64 Linux section
bytes and ELF relocation exports come from its bodies.bin and records.json.
Only offset, type, symbol and addend/width information enter relocation
selection. The recorded target_va and got_relative_target are unused.

## Observations and inference

* The verifier reads indexed FDE lengths, CIE links, signed PC-relative
  starts and ranges from .eh_frame, checks catalogue body hashes, decodes
  the two full windows and checks direct jump targets against instruction
  starts. Their first calls at 0x582485f and 0x5824c7c select 0x5821250.
* Same-build peer 0x5824340 supplies shared symbol/type bindings including
  u64, allocation, deallocation, overflow and unwind. Its anonymous PC32
  panic location is a placement hypothesis shared by these specializations.
  For each four-byte field the verifier compares signed S + A - P, with
  A = -4 and S the function, PLT entry, GOT slot or data address. Log
  offsets and destinations are hex, ELF types 2/4/9 are PC32/PLT32/GOTPCREL.
  No instruction bytes are written or masked.
* The object stride comparisons and inline cleanup increments distinguish
  40 and 8. Independently matched vector drops at 0x57d8340 and 0x57e36f0
  advance by these strides and load the same Arc slow slot resolving to
  0x5a8e7c0. Their final cleanup calls agree with 0x232df6a. This supports
  the anonymous PLT32 drop choices and the shared slow path despite distinct
  object symbol hashes. Layout does not identify original Rust type names.
* Growth helpers 0x5962770 and 0x5962380 set alignment 8 and sizes 40
  and 8 respectively. The opposite scalar copy at 0x2cd7ac0 is called
  by 0x232dd30, another stride-40 reader. Its growth call at 0x232dec0
  selects one of 14 RELATIVE aliases. Using that slot predicts +0x196.
  A different valid alias fails. For stride 8 the five aliases leave
  +0x130 unresolved. The observed field resolves to the expected helper
  but does not independently select a slot. No alias search for a match.

| Existing row suffix | Original raw | Predicted fields | Residual differing byte offsets |
| --- | ---: | ---: | --- |
| tx-attach-5824840 | 745/795 | 16/16 | none |
| block-arc-5824c60 | 646/696 | 15/16 | 0x130–0x132 |

Thus 97 of 100 original differences are explained. The entire second
growth field stays open including its coincidentally equal high byte.
The log retains both original counts. These are algebraic checks on
existing object exports. No linked artifact, exact compiler provenance,
exhaustive CFG, unwind equivalence or runtime behavior claim follows.

## Offline replay from repository root

With the node, work/index/node-115-fde.tsv, catalogue, Python 3.12,
Capstone 5.0.7 and pyelftools present, run

```sh
p=research/work-items/RE-005-node115-nested-serialization-063-proof
python3 "$p/verify.py" > work/063-replay.log
diff -u "$p/offline.log" work/063-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier checks original object hashes and rejects low-bit corruption
of each target length and destructor displacement in memory, plus a wrong
same-helper growth prediction. See [offline.log](offline.log).
Preflight make doctor and make verify passed before packet creation
(39 imported files, 15,981 manifests). No captured execution. Integration
review owns full-suite checks and submission limits.
