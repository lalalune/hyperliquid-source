# RE-001 node #115: remaining duplicate-rejecting map visitors, 0x2b50450 to 0x46ff2e0 (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: why did the `IndexMap` visitors that RE-001-node115-alt-dec24-seqmap-visitors left open differ from every
earlier build in key copies, drop loops and block order?

## Result

Ten complete `.eh_frame` functions, 12,695 bytes, 11,424 raw-equal before relocation. All bytes outside the recorded
relocation fields are equal; the `GOTTPOFF` fields of `RandomState::new()` are compared with the psABI IE-to-LE rewrite.
With them every open `visit_seq` of the 0x2b4bdc0..0x2b64327 cluster is matched.

| Start | Bytes | Harness map | Reader | Build |
|---|---:|---|---|---|
| 0x2b50450 | 1,251 | User, `Vec<ExtraAgent>` | rmp_serde slice array | vec-values |
| 0x2b537f0 | 1,469 | User, FeeUserState | byte string as a sequence | fee-values |
| 0x2b54070 | 1,251 | User, `Vec<SubAccount>` | rmp_serde slice array | vec-values |
| 0x2b5ca60 | 1,352 | User, `Vec<ExtraAgent>` | byte string as a sequence | vec-values |
| 0x2b5ee40 | 1,215 | SettledOutcome, SettledOutcomeSpec | rmp_serde slice array | outcome-values |
| 0x2b62150 | 901 | SettledOutcome, SettledOutcomeSpec | serde_json `StrRead` | outcome-json |
| 0x2b62c80 | 1,352 | User, `Vec<SubAccount>` | byte string as a sequence | vec-values |
| 0x2b63ac0 | 1,264 | SettledOutcome, SettledOutcomeSpec | byte string as a sequence | outcome-values |
| 0x46fb490 | 1,389 | User, FeeUserState | byte string as a sequence | fee-drops |
| 0x46ff2e0 | 1,251 | Address, NonceSet (`VecDeque<u64>`) | byte string as a sequence | fee-values |

## Observations

The visitor source is the one of the earlier packets. The differences came from how rustc splits the crate into codegen
units and from which helpers have other users. `builds.tsv` lists the unit count of `alt_state_decode` and the maps read.

* Vec values: the visitor is in the unit of `IndexMap::insert_full` for its map (otherwise the key is copied once more).
  `<Vec as Drop>::drop` and `<RawVec as Drop>::drop` share a unit that is not the visitor's, which gives a drop loop with
  the buffer pointer in a stack slot. For byte strings, `SeqDeserializer::size_hint` is also outside the visitor's unit.
* Fee values and 0x46ff2e0: the target hashes the key with an out-of-line call and has `IndexMap::insert_full` inlined.
  This appears when other code looks keys up in the same map (feature `map-lookups`).
* 0x2b537f0 and 0x46fb490 are the same map and reader. The second is equal only when the value's drop glue has another
  user (feature `value-drops`), as three JSON visitors of the earlier packet.
* Outcome values need that extra drop user but no lookups.

## Limits

* The map types are the harness's. They fix size, niche and drop glue; equal code does not prove a name.
* Unit counts, the choice of maps, the lookups and the extra drop user are build devices found by search. They are not
  claims about the node's crate layout or about where the node uses these maps.
* Direct calls must reach a #115 function start or a PLT stub. Callee identity, unwind records, LSDAs and the identity of
  the thread-local variable are not compared.
* Still open: the question maps 0x4700820, 0x4701c90 and 0x470f750, and the seven visitors in 0x4ed74f0..0x4ee2877.
  In the question maps the target inlines the bucket drop loop and calls the value's drop glue; no build here does both.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles
each build of `builds.tsv` twice, each time with a new empty `CARGO_HOME`, and requires equal bodies and this census.

```sh
p=research/work-items/RE-001-node115-alt-dec24-seqmap-pair-visitors
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_seqmap_pair_visitors_115.py
```

`offline.log` holds the output.
