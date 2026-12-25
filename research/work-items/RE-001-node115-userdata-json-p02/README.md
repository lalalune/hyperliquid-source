# Orderbook UserData JSON reader (partial; 1 window)

Question: does the source change that closed the MessagePack `UserData` readers
(`RE-008-alt-userdata-reader-p02`) also give the serde_json reader at `0x1e94860`
(2,983 B, foundation part p02 list, unregistered)?

## Result (partial; no gate changes)

| Component | Windows | Bytes | Raw-equal bytes |
| --- | ---: | ---: | ---: |
| orderbook (first-party) | 1 | 2,983 | 2,689 |

`0x1e94860` is equal, outside its recorded relocation fields, to
`<&mut serde_json::Deserializer<StrRead> as Deserializer>::deserialize_struct::<UserData::__Visitor>`
built from `harness/` (the `RE-001-node115-state-json-readers` harness with the two changes below).
Its one thread-local field (RandomState keys) is a recorded GOTTPOFF relaxation. The census
(`census.py`, the same fork as in `RE-008-alt-userdata-reader-p02`) is restricted to this start
(`plan.json` key `only`). Every number is in `offline.log`.

## Source changes against `RE-001-node115-state-json-readers/harness`

1. `l/src/book.rs`: `UserData { e: Ntl, a: SeqMap<Perp, PerpData> }` (was `a, e`). Control A
   (old order) gives a 3,512 B reader and no match.
2. `l/src/exch.rs`: `SeqMap::default()` is `SeqMap(IndexMap::default())` (was
   `IndexMap::with_hasher(S::default())`). Control B (old default) has the right length, 2,983 B, but
   no equal body.

## Reproduce

    bash research/work-items/RE-001-node115-userdata-json-p02/rebuild.sh OUTDIR
    python3 research/work-items/RE-001-node115-userdata-json-p02/census.py --verify
    python3 -B -m unittest -v tests/test_orderbook_userdata_json_p02_115.py

The first `rebuild.sh` run in `offline.log` was made before `census.json` existed, so its last
step (recheck of the saved packet) failed; the recheck that follows it in the log passed.

## Unknowns

* Whether the node source spells the default as `IndexMap::default()` or something that lowers the
  same way is not decided by these bytes.
