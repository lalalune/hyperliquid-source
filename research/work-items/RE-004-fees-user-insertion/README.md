# RE-004 #3913 · FeeTracker user insertion with direct value cleanup

Fees on Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 01977902f981362759d6b808a9be646dd01fbff2. Static ELF virtual
addresses, exclusive ends. Three selected comparisons. No gate change.

## Observations

The [fees inventory](../RE-004-node115-fees-owner-inventory/) has a
second collection path. Indexed E8 callers and full FDEs are in census.json.
The MessagePack call at 0x3080ba9 reaches 0x470bc90. It caps the size
hint at 0x1084, reads a pair at 0x470bdd4 via 0x31375b0 and hashes via
0x4717440 at 0x470bf15. The JSON call at 0x3fc60c5 reaches 0x4704a00.
Its pair and hash calls at 0x4704aab and 0x4704b2e reach 0x3f79910 and
0x4717440. At 0x470bf3a and 0x4704b6e both paths use 0x3ec9b40. A third
call at 0x46fb71c comes from a byte-string visitor that remains unmatched.

The two visitors call 0x46ec970 at 0x470bf6d and 0x4704ba1 on replacement
and construct the overlapping immediates for "duplicate key". The
[collection model](../RE-004-fees-user-collection/) explains these paths
as insertion into an ordered user map, followed by disposal of the old
value and an error on duplicate keys. A 248-byte pair gives floor(1 MiB /
248) = 4228. The bucket stride is 256. The inferred names and the
allocation limit do not establish a maximum user count.

## Comparison

| ELF interval | FDE | Raw equal | PC32 | PLT32 | GOTPCREL | GOTTPOFF | LSDA |
|---|---|---:|---:|---:|---:|---:|---|
| 0x470bc90..0x470c20d | 0x12c0da8 | 1270/1405 | 4 | 14 | 13 | 2 | 108 at 0x34ad8c |
| 0x4704a00..0x4704dbd | 0x12c042c | 843/957 | 4 | 12 | 10 | 2 | 92 at 0x34a520 |
| 0x3ec9b40..0x3ec9fdf | 0x12703a0 | 1061/1183 | 11 | 6 | 14 | 0 | 76 at 0x30f208 |

The model crate takes the value destructor address as well as the lookup
addresses. This supplies compilation context. The original module layout
is unknown. With 16 codegen units and ThinLTO both builds give identical
STT_FUNC bytes and placements. Each matches just one indexed FDE of its
size outside relocation fields. Removing the destructor context gives
973 bytes for JSON. The 1405-byte MessagePack control shares the first
16 bytes but has 1083 differences outside possible relocation fields.
Neither the old 0x2b4c770 visitor nor the old 1133-byte insertion at
0x26f4ab0 is counted again.

There are zero raw-equal bodies, three relocation-qualified bodies and
one excluded mismatch in these four candidates. Of 3545 registered bytes,
3174 agree raw. Two visitors supply 2362 first-party bytes. The 1183-byte
IndexMapCore specialization is a vendored dependency. The verifier applies
S+A-P to 88 four-byte fields and checks four register-preserving x86-64
initial-exec to local-exec relaxations of RandomState KEYS. The observed
TPOFF32 is -0x450 within PT_TLS size 0x1180. Original TLS symbol placement
is unresolved. No other changes are allowed. Destinations in BINDINGS
are target-derived hypotheses. The replay checks shared symbols, direct
calls, dynamic slots, empty table 0x648f9c8, control bytes at 0x450150,
panic locations, CIE, personality, FDE instructions and LSDA. The two
indexmap locations at 0x647a8c8 and 0x647a880 have line drift from 347
to 344 and 530 to 527. Path prefixes and lengths differ.

## Replay

From the repository root with the pair and collection packets' locked
dependencies cached, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33,
run the following. Only reconstructed tests run.

```sh
set -eo pipefail
base=research/work-items/RE-004-fees-user
bash "$base-pair/build.sh"
bash "$base-collection/build.sh"
p=$base-insertion
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.log records the rustc 1.95.0 revision, input hashes and seven
tests covering hints on both sides of the limit, ordering, duplicate
and malformed keys, defaults and truncation. census.py --write emits
unlinked bodies.bin and census.json. The default replay verifies both.
offline.log includes the 28360 single-bit, 92 displaced binding, six
shifted extent and 31 data, unwind or dynamic mutation checks.

## Gaps

0x46fb490 measures 1389 bytes in both images with 383 differences outside
even the possible TLS rewrites. The earlier 0x2b537f0 remains open too.
The helper diagnostics in census.json compare sizes and relocation masks
only. In this build 0x3f79910 measures 1063 vs 1104, 0x4717440 measures
388 vs 363 and 0x46ec970, 0x3d95c80 and 0x3ddd0e0 measure 172 vs 397.
No helper or twin credit. Full call, data, vtable, component denominator
and whole-ELF identity remain open. Next compare JSON pair cleanup at
0x3f79910 with the caller's distinct I/O error handling.
