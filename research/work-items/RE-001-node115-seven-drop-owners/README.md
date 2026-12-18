# RE-001 #3929 · Which registered component drops have identical library counterparts?

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Catalogue and source baseline
feaa4e91e0a175ffaf5d32c4d01ab98973ff1d7d. Static analysis only.

## Observations

Two p05 builds reproduce four drop_in_place shapes at registered
component starts. [review.py](review.py) screens every text FDE of
each exact size. All 75 matches also have matching interpreted unwind
programs. A second check requires an identical ordered sequence of
field offsets, kinds, linked addresses and resolved destinations within
each group. This discriminates between identical code with distinct
helper bindings.

| Seed | Bytes | Qualified | Equal bindings including seed | Of these rust-core | Raw equal across qualified | Outside fields |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x3cedcd0 | 171 | 8 | 8 | 4 | 1308/1368 | 1304/1304 |
| 0x36d42f0 | 202 | 41 | 7 | 4 | 7523/8282 | 7462/7462 |
| 0x2776b70 | 110 | 17 | 1 | 0 | 1555/1870 | 1530/1530 |
| 0x1885960 | 327 | 9 | 5 | 0 | 2684/2943 | 2655/2655 |

[records.json](records.json) contains the compiled bytes and alias names,
relocations, FDE extents, hashes, all differing byte offsets, caller PCs,
reference paths, operands and catalogue IDs. Fields are offset, relocation
kind, linked VA and final VA. Caller sites give PC, kind, operand and
destination after GOT lookup. Paths use f for functions and d for data.
The search records one shortest path per referrer in the recovered graph.

| Member | End | Raw | Evidence |
| --- | --- | ---: | --- |
| staking 0x3cedcd0 | 0x3cedd7b | 163/171 | calls at 0x3cf5d87 and 0x3d05ad7 |
| bridge 0x36d42f0 | 0x36d43ba | 184/202 | calls at 0x3689f84, 0x3689f98 and 0x370e9a0 |
| bridge 0x3cfb7c0 | 0x3cfb88a | 183/202 | table address loaded at 0x3c59a99 |
| bridge 0x3f312a0 | 0x3f3136a | 183/202 | call at 0x3feb613 |
| info-api 0x2776b70 | 0x2776bde | 90/110 | calls at 0x273bd06 and 0x273bf16 |

The 171-byte group shares 0x635de30 via 0x64df4a0 and 0x390feb0.
It includes three foundation entries. The seven 202-byte matches with
equal bindings share 0x4590880, 0x635de30, 0x393b100, 0x635de30 and
0x63f0a50 in order. In 0x3c598f0 the instruction 4c8d3d58da8102
loads r15 with 0x64774f8. That slot relocates to 0x3cfb7c0, followed
by 0x48, 8, 0x3657b40 and 0x36578e0. This is consistent with a Rust
vtable containing a drop entry, size, alignment and two methods.
The reference establishes a data path. Dynamic dispatch remains unobserved.
The Info API example reaches 0x247cc70 and 0x24fbeb0 at +26 and +34.
None of the other 16 matches, all classified rust-core, has the full
same sequence. The [snapshot row evidence](../RE-001-node115-snapshot-row-drops/)
identifies the 56-byte map value and 80-byte deque element paths behind
those two addresses. An EpochValues probe match alone would obscure this
L4 snapshot context.

## Staking control with a compiled caller

The fourth group has six node-runtime and three staking entries. None
has a rust-core entry in the group. The [EpochTracker reader](../RE-001-node115-staking-map-closure/)
at 0x1f0c9c0 calls 0x1d9de50 at 0x1f0d6a7. The compiled caller field
+3304 names exactly the drop_in_place symbol found by this replay for
EpochTracker of BTreeSet of User. The CStaking map visitors 0x182ac30,
0x1d793e0 and 0x48045b0 each directly call their corresponding drop
0x1885960, 0x1d9de50 and 0x485a2c0 four times. All three drops have
299/327 raw bytes equal. The name is a probe type. CSigner versus User
in the original remains unresolved.

Five copies including 0x1885960 and 0x1d9de50 share one set of linked
addresses. The other four including 0x485a2c0 share another. At +89,
+141, +247 and +309 the first set resolves to 0x24ffd40, 0x2483b90,
0x2447f90 and 0x246e3a0. The second resolves to 0x585cfa0, 0x5252730,
0x51dc470 and 0x5242510. Whether the different helper addresses have
equivalent behavior is a separate question. Preserve the three staking
members with these caller witnesses.

## Ownership proposal and limits

For these four groups, propose moving a component drop into the shared
compiler glue inventory when a registered rust-core counterpart passes
both checks. The first four table rows above are the entire proposed
delta to [members.tsv](../RE-001-node115-staking-map-closure/members.tsv).
Keep the Info API entry pending helper attribution. Preserve each physical
range once, regardless of probe aliases. The prior comparison classes
survive for retained rows. The staking entry already had a raw match by
another comparison. The p05 result here uses the pre-link object.

| Component | Proposed | Raw | Relocation only | Extent miss | Open |
| --- | ---: | ---: | ---: | ---: | ---: |
| bridge | 345 | 144 | 189 | 0 | 12 |
| evm | 578 | 170 | 335 | 0 | 73 |
| staking | 758 | 344 | 383 | 5 | 26 |
| dex-registry | 616 | 180 | 426 | 0 | 10 |
| l1-shared | 607 | 49 | 509 | 0 | 49 |
| info-api | 537 | 99 | 430 | 0 | 8 |
| evm-rpc | 165 | 10 | 136 | 0 | 19 |
| Total | 3606 | 996 | 2408 | 5 | 197 |

These counts isolate this decision. They exclude any further changes
suggested by the [bridge tuple comparison](../RE-001-node115-seven-cleanup/).
Generic parameters remain ambiguous. Five probe names fit the bridge
body alone. The underlying types may belong to first-party code.
Registration, progress and gates remain unchanged. Indirect calls,
data boundaries, non-FDE code, raw unwind encoding, LSDA, final linking
and full helper identities remain open. Next compare the four pairs
of EpochTracker helpers and their element cleanup chains.

## Reproduce

From repository root with the baseline Git object available, Linux
x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, binutils 2.42,
rustc 1.95.0. The locked p05 harness uses release optimization, overflow
checks and ThinLTO. Use fresh directories or reuse both epoch builds.

~~~sh
p=research/work-items/RE-001-node115-seven-drop-owners
h=research/work-items/RE-001-node115-vendored-p05-json-access
CARGO_BUILD_JOBS=2 bash "$h/build.sh" work/p05a13
CARGO_BUILD_JOBS=2 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" cargo +1.95.0 build --release --offline --locked --manifest-path "$h/harness/Cargo.toml" --target-dir work/p05b13
python3 -B "$p/review.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Use --write to regenerate records and --cache only after a full scan.
Each mask covers four bytes at a PLT32 or GOTPCREL relocation with
addend -4. Both object builds agree on bytes and field structure.
One-byte shifts and a flipped first byte fail. Flipping a masked bit
preserves normalization while changing the linked address. This control
motivates comparing resolved operands separately.
