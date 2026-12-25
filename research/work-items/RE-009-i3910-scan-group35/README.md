# RE-009 #3910 · Which checkpoint rows survive an ordinary link?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The node and the newly compiled probe
were only read as data.

**Keep the existing Storage profiles.** The 44 checkpoint comparisons in
[PR #21087](https://github.com/lalalune/hyperliquid-source/pull/21087)
at `cdc638f715abe2378369fee274786954228f2b12` improve the older reference
check, but leave all six independent Storage questions open. A separate
ordinary link retains 43 of the target profiles using 42 distinct functions.
This comparison changes no registrations or gates.

## Whole caller records

[compare.py](compare.py) reruns the existing classifier on all 44 input
records and compares complete callers, including any losses. The earlier 29
are the actual post-LTO rows from [group-check](../RE-009-i3910-group-check/).
The current comparison uses [the 142 first-party rows](../RE-009-i3910-storage-integration/),
with `0x51eb190` kept under rust-alloc. [comparison.json](comparison.json)
lists every changed class, the previous comparison and the 19 owners
outside first-party Storage. Fourteen of those owners are Foundation, one
is Node Runtime, two are rust-alloc and two are vendored dependencies.

| Population | Bytes | Fields | Accepted | Writable | Differing |
| --- | ---: | ---: | ---: | ---: | ---: |
| Old group of 29 | 15,554 | 568 | 513 | 36 | 19 |
| Same 29 in the new build | 15,554 | 568 | 522 | 36 | 10 |
| Fifteen additions | 17,195 | 571 | 481 | 58 | 32 |
| All 44 | 32,749 | 1,139 | 1,003 | 94 | 42 |
| Current 25 common Storage rows | 23,777 | 849 | 773 | 71 | 5 |
| New group on those 25 | 23,777 | 849 | 744 | 71 | 34 |

The historical 126-caller selection improves from 2,516 to 2,576 accepted
fields. Sixty-four gains and four losses yield that net increase. Both
height lookups lose `+0x595` and `+0xd5c`. Against the current profiles,
either the 22 historically selected callers or all 25 overlapping callers
lose 34 accepted fields and gain five. Twenty-seven losses become `other`
and seven become `callees`. Replacing all 25 would take the 142 rows from
3,071 to 3,042 accepted references and from six to 35 differences.

All five gains are [the marker coordinates](../RE-009-i3910-marker-followup/).
The harness explicitly supplies `base/src/fu.rs` line 256 column 23 and
`db/src/db_hub.rs` lines 62, 66 and 68 at columns 41, 14 and 14.
The former is shared by `0x1692ca0+0x1e9` and `0x1696b10+0x24`.
The latter are at `0x1692ca0` offsets `+0x24a`, `+0x2cf` and `+0x276`.
The new link has the same 160-byte gap from the first hub descriptor to
the Debug pair as the old group. The #115 gap is 72. Line and column
padding also appears in the new scan and restore harness. In particular,
`0x44681e0+0x5a5` agrees with the supplied line 317, column 27 in
`db/src/db_home.rs`. The adjacent save call at `+0x5b0` reaches a 993-byte
function in this link versus 834 bytes at `0x422f320` on #115.

The earlier unresolved [archive scan projection](../RE-009-i3910-scan-pair/) at
`0x2698000+0x4c5` is outside the new checkpoint callers. A full search
of the linked 7,181,479-byte text section also finds no match for that
1,484-byte caller, its 514-byte projection at `0x231bc30` or its 696-byte
cleanup at `0x26b51d0`. Their masks are the 41, 12 and 24 four-byte
external fields from the integration edge table. The [later archive
link](../RE-009-i3910-spec35/) reaches the projection independently.
Its caller does not occur in the incoming group.

## Distinct definitions in the new ELF

The incoming harness uses a stand-in linker that retains object files.
[build.sh](build.sh) and [link.py](link.py) used the same pinned source,
ThinLTO, release profile and locked dependencies on a single Linux CPU.
The first link reported missing RocksDB symbols. The ordinary link used
the existing RocksDB and Snappy archives, shared LZ4, zstd, zlib, bzip2
and libstdc++. No symbol was forced live. [build.log](build.log) records
the hashes, 20 missing-symbol diagnostics and successful ELF hash
`e4ac4eda007248ae18855a33095e2bed1cc8b2e2b0bd78f6160e635858bad67d`.

* The compiler emitted the 128-byte marker in db unit 09 with all six
  relocation positions. LLD removed its section and the complete text
  search finds no masked copy. This repeats the earlier 29-row result.
* The 3,467-byte height lookups at `0x25d3f20` and `0x59ffa30` both match
  the same single body at `0x326c00`, emitted in gossip_db unit 00 with
  102 relocations. The operand at `+0x39` reaches `0x327990` in this ELF.
  The corresponding #115 operands reach different Display helpers at
  `0x25eb3b0` and `0x5a2edc0`. Three matching 61-byte Display definitions
  exist here. Only one is the target of the surviving height lookup.
  The scan and restore both use `0x312f50` for `0x44dbed0`.
* The directory function `0x1501290` has two masked hits. The scan at
  `0x4468e30+0x80` and both lookup profiles at `+0x93` reach
  `directories` at `0x2e9fd0`. The other hit is `others` at `0x2eaba0`,
  whose source inverts the directory filter.
* The 43 target rows have 28,089 equal bytes outside 1,133 four-byte
  fields. These counts include both height comparisons. All 89 references
  to other group members reach compatible linked definitions when
  considered individually. The two existing RawMutex helper checks fail
  at `0x1560e30+0xd1` and `0x1570bf0+0xb9`. Both were already `other`.
  The 94 writable accesses include 75 to a static with a 222-byte
  initializer, three to one with an 814-byte initializer and 16 to BSS.
  No runtime contents are inferred.
* Against #115 the normalized unwind comparison agrees in 36 target
  rows. Five differ by padding. The call-site ranges at `0x15612a0` and
  `0x1561530` differ. A linked profile mask alone cannot decide unwinding.

## Replay

The 44 input records are addressed by their SHA-256. The replay checks the
current integration first. For this historical comparison it restores
the verified `scan-pair` caller at `0x2698000` and requires the original
profile table with SHA-256
`37b138fb1d759db8acc79211c35b244c7be62b66216fa256bbff06eaa3841afe`.
If the incoming records are absent from the checkout, the checker reads
the pinned local Git object with lazy fetch disabled. Python 3.12.14,
NumPy 2.4.4, Capstone 5.0.7 and pyelftools 0.33 were used here.

```sh
p=research/work-items/RE-009-i3910-scan-group35
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
```

[live.json.xz](live.json.xz) retains measured ELF displacements, symbol
identities, normalized frames, linked digests, both object identities
and the removed section. [replay.py](replay.py) verifies the recorded
addresses and linked checksums against the common non-field bytes.
[offline.log](offline.log) includes 12 negative controls. The offline
replay uses the incoming classifier's recorded descendant decisions.
It does not redo the full text search or discover every referent.

For an optional fresh link, supply the local Git object and point
`NATIVE` at the two archives in [build.log](build.log). Use Rust 1.95.0,
the listed shared libraries and a fresh scratch directory. The link and
[capture](capture.py) repeat the text searches and direct checks.

```sh
nice -n 17 taskset -c 7 bash "$p/rebuild.sh" work/scan-group35-new
```

Absolute linked addresses can vary. The new comparison is a test of the
given source and compiler profile. It establishes neither independent
source coordinates nor complete joint linkage or whole-node behavior.
