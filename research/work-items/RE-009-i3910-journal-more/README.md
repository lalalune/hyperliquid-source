# RE-009 #3910 · Slot and account writers and stored code reader

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. The tests execute separately compiled Rust on synthetic inputs.

## What changed

The [reference audit](../RE-009-i3910-storage-reference-check/) at
`cc170c85c3ed64f37a30721dce4d9e42a4cc7a82` had 15 `other` fields in
these three callers. The new [records](records.json) resolve all 15
from the Rust objects. The audit now accepts **73 of 75 fields**, comprising
46 functions, 11 constants, 15 symbols and one source location. The other
two remain `cell` even though their address and static initializer match.

| FDE with exclusive end | Unplaced bytes equal | Outside fields | Accepted references | Placed bytes equal |
| --- | ---: | ---: | ---: | ---: |
| Slot `0x38dcca0..0x38dd124` | 1,039/1,156 | 1,028/1,028 | 32/32 | 1,156/1,156 |
| Account `0x38dd130..0x38dd6ce` | 1,342/1,438 | 1,330/1,330 | 27/27 | 1,438/1,438 |
| Reader `0x3916520..0x3916862` | 771/834 | 770/770 | 14/16 | 834/834 |

[Compiler bytes](unplaced.json) precede placement. The 75 four-byte
relocations occupy zero-filled fields in those ET_REL inputs. The audit
uses the compiler's relocation offsets when comparing each function.
[compare.py](compare.py) also checks the three unplaced hashes, offsets,
kinds and referents against the
[prior independent placement](../RE-009-i3910-journal-placement/).
It applies the predicted destinations from outside these spans and
compares all 3,428 bytes without masks. These functions were already
registered. This packet requests no new windows or milestone credit.

## Call targets

Offsets below are the first byte of a relocation relative to its FDE
start. [legacy.json](legacy.json) retains the earlier negative records.
The last column gives the measured compiler and node sizes in bytes.

| Caller | Offset | Destination | New referent | Old B | New and node B |
| --- | --- | --- | --- | ---: | ---: |
| Slot | `+0x5e` | `0x3d40850` | FixedBytes address serializer | 5 | 729 |
| Slot | `+0xc3` | `0x43be570` | U256 lower hex | 431 | 428 |
| Slot | `+0x270` | `0x38f6c90` | I/O error cleanup | 170 | 206 |
| Slot | `+0x2dd` | `0x14c37f0` | Buffered append | 6 | 171 |
| Slot | `+0x33b`, `+0x3cd` | `0x5c54780` | serde_json Error::io | undefined | 120 |
| Account | `+0x59` | `0x3d40850` | FixedBytes address serializer | 5 | 729 |
| Account | `+0x234` | `0x465c560` | Balance entry | 241 | 374 |
| Account | `+0x25a` | `0x38f6c90` | I/O error cleanup | 170 | 206 |
| Account | `+0x2a3` | `0x4661d50` | Nonce entry | 361 | 352 |
| Account | `+0x33b` | `0x5c54800` | serde_json Error::syntax | undefined | 121 |
| Account | `+0x35c` | `0x4652d10` | Code hash entry | 319 | 458 |
| Account | `+0x424` | `0x14c37f0` | Buffered append | 6 | 171 |
| Reader | `+0x19` | `0x31a0a10` | rmp-serde any_inner | 2,125 | 2,137 |
| Reader | `+0xff` | `0x5bde030` | REVM analyze_legacy | 1,347 | 1,346 |

[frame.rs](frame.rs) inlines the address adapter, reuses the LF helper
and retains both by-value and pointer-based error cleanup. The append
body follows node115-base's write and flush sequence. As in the
[contract writer](../RE-009-i3910-journal-reference/), scratch copies
of liner and record_writer expose the two fields and keep the opener
out of line. All ThinLTO objects from the static library participate
in the comparison, including the serde_json error constructors.
With both compact and pretty formats, the nonce entry calls the 322-byte
itoa 1.0.11 formatter at `0x46ef580` through its `+0x81` field.

[adapter.rs](adapter.rs) uses rmp-serde's borrowed slice reader,
Alloy Bytes and REVM Bytecode::new_raw_checked. A vector reader shares
the byte visitor. [decode.rs](decode.rs) links this adapter with
tikv-jemallocator. Only the final host compilation sets
`-Cllvm-args=-simplifycfg-branch-fold-threshold=0`. The adapter rlib uses
the default. The [earlier legacy analysis](../RE-009-i3910-journal-legacy/)
explains the scratch bitvec 1.1.1 capacity guard in Drop. This build
uses that same guard and unchanged REVM 41.0.0, rmp 0.8.14 and
rmp-serde 1.3.0.

The reader's `+0x81` and `+0x2cd` operands reach GOT slot `0x64e6c78`.
Its relocation names `.data` at `0x64fdfc0`. The sole corresponding
object in the decoder build is the 16-byte `Bytecode::default_ref::DEFAULT`
from `revm-bytecode-41.0.0/src/bytecode/mod.rs` line 113. It has no
relocations. The [initial bytes](default.json) match the ELF exactly.
A OnceLock can change at runtime, so both entries retain the audit's
writable-state classification.

## Controls and limits

All four [alternative builds](controls.json) preserve the unplaced caller
hash. The checker rejects the changed referent in each case and reports
differences outside fields for equal-sized alternatives.

| Change | Destination | Result |
| --- | --- | --- |
| Remove pretty account formatting | `0x4661d50` | 668 bytes instead of 352 |
| Remove the vector reader | `0x31a0a10` | 2,126 bytes instead of 2,137 |
| Default branch folding in both compilations | `0x5bde030` | Same size, 13 bytes differ from `+0x4e5` through `+0x4f2`, excluding `+0x4ed` |
| Threshold zero in both compilations | `0x31a0a10` | Same size, bytes `+0x56`, `+0x57`, `+0x64` and `+0x65` differ |

The checker rejects each of the 15 old referents and individual low-bit
changes to all 16 initializer bytes. The 13 offline tests cover row
layouts, LF-framed file output, all account field subsets, serialization
failure, malformed MessagePack and hex, delegation lengths and versions,
truncated instructions, jump bits and empty allocations.

[Supporting records](helpers.json) retain 18 comparisons including
repeated builds. Twelve have all references accepted. The audit's
`code` class tests FDE size, masked code and candidate membership.
It does not certify every dependency of a matching function.

* Each append build has five deeper differences at `+0x18` and `+0x5d`
  for the opener, `+0x51` for the gate, `+0x65` for flushing and `+0x94`
  for cold writes.
* The rmp-serde visitor has five deeper differences at `+0xa7` for
  numeric decoding, `+0x5ba` for error cleanup, and `+0x80d`, `+0x81c`
  and `+0x847` for result cleanup.
* Three serializer references reach the writable CPU feature cache at
  `0x6500098`. Runtime contents, transitive equivalence, the original build
  graph, complete Storage ownership and whole-ELF identity remain open.

## Offline replay

Run from the repository root with the authenticated node, Linux x86-64,
Rust 1.95.0, GNU binutils, Python 3.12, pyelftools 0.33, Capstone 5.0.7
and a populated crates.io cache. [build.sh](build.sh) uses a fresh output
directory and one Cargo job. It verifies the node and the adjusted locks
from the existing DB and serde_json probes. [compile.py](compile.py)
builds the callers, tests and counterexamples. See [NOTICES](NOTICES)
for upstream terms.

```bash
set -e
w=research/work-items
p=$w/RE-009-i3910-journal-more
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py"
python3 -B "$w/RE-009-i3910-journal-placement/replay.py"
mkdir -p work
tmp=$(mktemp -d "$PWD/work/journal-more.XXXXXXXX")
nice -n 15 bash "$p/build.sh" "$tmp/build"
python3 -B "$p/compare.py" --objects "$tmp/build"
```

The first check compares the retained records to the ELF. The last one
reruns the compiler candidate search and compares every saved record,
body, initializer and alternative with the rebuild. To export a fresh
set of records, add `--emit "$tmp/records"` to the last command.

[First build](first.log) and [clean replay](build.log) each passed all
13 tests. The first run printed the two lock hashes and called compile.py
separately. The second required those hashes in build.sh. Both used the
same compiler commands. [Linux comparisons](offline.log) record the
first extraction, static check and second extraction. [Static replay](static.log)
also includes the previous disjoint placement controls on macOS.
The build logs replace the checkout path with `.` and strip trailing spaces.
