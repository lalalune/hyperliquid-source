# RE-001 #3906: JSON reader of SeqMap<User, SpotUserState> (0x2b58580), node 115, independent rebuild (not registered)

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `foundation`. The function was on
the foundation-p05 and lead part lists; foundation-p02 took it because its own list is done apart from two parked
functions. Static analysis and compilation only. Nothing from the node is run.

## Result (partial; no gate changes; no window credited)

Withdrawn before landing: `RE-001-node115-alt-dec24-seqmap-visitors` registered the same extent first
(`node115-fa-dec24-seqmap-2b58580`, also compiled with lookup users). Its body digest
`f794747492eefb361ca85c1f18d6263743a46b9bf4f7ef3e43c0551cec1a4cb1` equals ours, so the two builds agree.
The rows this packet would have registered are kept in [withdrawn.json](withdrawn.json); nothing is added to
`research/byte-windows/`.

One complete `.eh_frame` function, 0x2b58580..0x2b589ba (1,082 bytes), equals the post-ThinLTO body of
`SeqMap` `Pairs::visit_seq` over a serde_json pair sequence outside its 28 relocation fields (968 raw-equal bytes).
It was unregistered on main 240af1f866 when this census ran. The same build also reproduces 0x2b631d0 (1,514 bytes, the rmp copy);
that window is already registered by `RE-001-node115-foundation-p07-seqmap-rmp-readers` and is not credited here.
A probe of this build against the 2,649 still-uncompared function starts of all part lists found no other new match.

## Observations

* 0x2b58580 is called from the serde_json `deserialize_seq` at 0x1e30485. It loads the `duplicate key` text, takes a
  `RandomState` from thread-local storage, and fills 0x70-byte buckets: a 20-byte key and an 80-byte value.
* The value drop `drop_in_place<SpotUserState>` is 0x22fa010 (registered by `RE-007-risk-spot-clearinghouse-drop`).
  The replaced-value drop (`Option<SpotUserState>`) is 0x2ac5760. It is called out of line, on the `None` path and
  before the error, and has six call sites in three visitors (0x2b4bdc0, 0x2b58580, 0x2b631d0). Its `None` niche is
  0x8000000000000001 (the L1Map `Large` variant takes 0x8000000000000000).
* The key hash is a call to `IndexMap::hash` 0x2b6e540, separate from `insert_full` 0x26f1a30.

## What made it match

* The harness is the one of `RE-001-node115-foundation-seqmap-json-visitors` (type library of
  `RE-008-alt-spot-evm-outcome`, JSON entry points in the library module `jsonx`). Two changes, both in
  `harness/l/src/jsonx.rs`: `read_s`/`read_b` of `SeqMap<User, SpotUserState>`, and three never-called lookup users
  of `IndexMap<User, SpotUserState>` (`get_index_of`, `get_mut`, `swap_remove`) kept alive with `black_box`.
* Control (build B in offline.log): without the lookup users the hash is folded into `insert_full`, the closest
  visitor is 1,034 bytes and nothing matches. This is the finding of the p07 packet (feature `lookups`) for the
  rmp readers, applied to the JSON reader.
* Negative result, not committed as a build: a small stand-in harness (crate_b of
  `RE-001-node115-foundation-dupkey-visitors-p02` with an 80-byte value of two VecDeque/BTreeMap stores) gives
  1,066 bytes. It inlines the `Option` check and calls the value drop directly, so the blocks are ordered
  differently. Codegen units 1, 4, 64 and 256 gave 1,240, 880, 1,066 and 1,066 bytes for its closest visitor.

## Inferences and limits

* Inference: #115 hashes `User` keys of this map from other code paths too (state transitions), which keeps the
  hash call out of `insert_full`. The lookup users stand in for those callers; their real names are unknown.
* Key and value types are those of the type library and fix layout, niche and drop glue, not the original names.
  One compiled body can fit several targets whose callees differ, so the label names the reader shape.
* Relocation fields are compared as relocations; callee identity is not compared. Unwind records and LSDAs are
  not compared.

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-seqmap-json-spot-p02
(cd $p && sha256sum -c MANIFEST.sha256)
bash $p/run.sh work/seqmap-json-spot > work/seqmap-json-spot.log
python3 $p/verify.py --self-test
python3 -m unittest tests.test_foundation_seqmap_json_spot_p02_115
```

[offline.log](offline.log) holds the output of `run.sh` (build A with the object digest, verification with six
rejected single-byte controls, control build B and its census) and of `overlaps.py` (empty).
