# RE-001 node #115: JSON visitors of insertion-ordered user maps (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: which source and build conditions give the duplicate-rejecting `IndexMap` visitors that the
dupkey packets (RE-001-node115-alt-indexmap-dupkey-visitors, RE-001-node115-foundation-p07-dupkey-*)
left open?

## Result

Five complete `.eh_frame` functions, 5,465 bytes, 4,927 raw-equal before relocation. All bytes outside the recorded
relocation fields are equal; the `GOTTPOFF` fields of `RandomState::new()` are compared with the psABI IE-to-LE rewrite.

| Start | Bytes | Harness map | Build |
|---|---:|---|---|
| 0x2b58580 | 1,082 | User, SpotUserState | lookups |
| 0x4704dc0 | 1,201 | User, UserCloidTracker | value-drops |
| 0x470a210 | 1,168 | User, PerpUserState | value-drops |
| 0x470b2d0 | 1,066 | User, SpotUserState | value-drops |
| 0x470e300 | 948 | Address, NonceSet (`VecDeque<u64>`) | lookups, value-drops |

All read a serde_json `StrRead` sequence of pairs and fail with `duplicate key` on a repeated key.

## Observations

* The p07 harness gave 0.92 to 0.97 for these bodies. Its types and visitor source are unchanged here; it differs in what
  else is instantiated. `maps.rs` reads only nine maps, once from MessagePack and once from JSON.
* 0x4704dc0, 0x470a210 and 0x470b2d0 call the value's drop glue out of line. They are equal only when that glue has
  another user (feature `value-drops`), as six MessagePack visitors of RE-001-node115-foundation-p07-seqmap-rmp-readers.
* 0x2b58580 and 0x470b2d0 have the same map and reader but differ in length. The first is equal without that extra user.
* 0x470e300 is equal with a `VecDeque<u64>` nonce set. The JSON reader 0x2b4e850 matched a `BTreeSet` value earlier, so
  #115 has both layouts behind JSON readers or the two maps differ.
* `FeeTrial.b`, `FeeTrial.n` and `UserFeeState.r` are plain `FeeRateMap` here, as in RE-004-fees-user-pair (224-byte
  state). The p07 harness had `Option`, which gives a 264-byte pair where the target has 248.

## Limits

* The map types are the harness's. They fix size, niche and drop glue; equal code does not prove a name.
* The lookups and the extra drop user are build devices, not claims about where the node uses these maps.
* Direct calls must reach a #115 function start or a PLT stub. Callee identity, unwind records, LSDAs and the identity of
  the thread-local variable are not compared.
* Still open: 0x46fb490 and 0x46ff2e0 (equal length, other registers), 0x2b50450, 0x2b54070, 0x2b5ca60, 0x2b62c80 (drop
  loop keeps a pointer in a stack slot), 0x2b5ee40, 0x2b62150, 0x2b63ac0 (cleanup calls the vector release out of line),
  0x2b537f0, 0x4700820, 0x4701c90, 0x470f750 and the seven visitors in 0x4ed74f0..0x4ee2877.

## Reproduce

From the repository root, rustc 1.95.0, pyelftools. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles
each build of `builds.tsv` twice, each time with a new empty `CARGO_HOME`, and requires equal bodies and this census.

```sh
p=research/work-items/RE-001-node115-alt-dec24-seqmap-visitors
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_seqmap_visitors_115.py
```

`offline.log` holds the output.
