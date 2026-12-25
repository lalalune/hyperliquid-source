# RE-009 #3910 · Storage hub and property cleanup

Linux x86-64 node #115 only. The input is `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All checks are offline and static. No captured binary is executed.

## Result

The 45 existing dependency functions compare **12,830 / 12,830 raw bytes**
after placement. Their unlinked compiler sections agree on 11,858 bytes.
The prior registered candidates agree on 12,369, so the gain is **461 raw
bytes**. The last 129 four-byte masks are removed. Of these functions,
44 newly agree in full. The 32-byte option cleanup at `0x4c2b8e0` already
agreed despite one remaining mask. The separately withheld eight-byte
control at `0x4e507a0` had no fields and keeps its prior registration.

| Existing Storage owner | Functions | Bytes | Prior raw | Compiler fields | Former masks |
| --- | ---: | ---: | ---: | ---: | ---: |
| Rust alloc | 19 | 7,898 | 7,616 | 137 | 78 |
| Rust core | 24 | 3,822 | 3,671 | 83 | 44 |
| Vendored crates | 2 | 1,110 | 1,082 | 37 | 7 |

These are conditional link placements. All 45 ranges already had coverage.
No new first-party text, data or unwind range is claimed. Component and
whole-ELF acceptance, Rust type provenance and runtime behavior remain open.

## Reproduce

Use Python 3.10 or later with Capstone 5 from the repository root.

```sh
d=research/work-items/RE-009-i3910-hub-drops
python3 -B "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The optional fresh owner build needs Linux x86-64, pyelftools, Rust/Cargo
1.95.0, gcc-13 and the vendored build inputs. Supply a fresh directory.

```sh
scratch=$(mktemp -d)
bash "$d/build.sh" "$scratch/build"
```

`build.sh` copies both owner packages and their lifetime dependency,
including the original lockfiles. The current local DB dependency requires
vendored shlex 1.3.0 beside 2.0.1. Offline metadata refreshes the copies
before each locked, single-job release build. The original files stay
unchanged. Both release profiles keep their existing ThinLTO, overflow
checks and per-package codegen settings. `build.log` retains the toolchain
and lock hashes, compile output and warnings with scratch paths shortened.
The exact extra flags are `-C link-arg=-Wl,--emit-relocs -C save-temps -C link-arg=-Wl,--threads=1`.
Only the Rust build is run. `capture.py` extracts the three unlinked
ET_REL text sections and all 33 RELA records. Their non-field bytes and
field offsets, kinds and addends agree with the earlier owner builds.
A second clean build is recorded in `fresh.log` and `fresh-owner.json`.
Both captures agree on every text byte, offset, relocation type and addend.
The symbol check omits Rust hash suffixes, LLVM numeric suffixes and
anonymous-section digests. Object names and digests differ across paths.

`compiler.json` pins the other Rust captures, source probes, options,
validation logs and relevant current DB files. The source text slices
come from the existing independent Rust rebuilds under RE-009.
The prior linked owner bodies only check the new unlinked sections
after clearing their compiler fields. `external.json` identifies 17
separate helper comparisons. Fifteen match raw, while `format_inner` and
`NulError::fmt` still have three masks each in their own comparisons.
This qualification applies to the helper bodies, even though each call
site below has a concrete destination.

## Isolation and bindings

The proposed start addresses and compiler sizes are inputs. The resolver
withholds all 46 complete bodies together, removing their FDE entries
and overwriting text, FDE records, parsed exception tables and unwind
search entries. Fills 0x55 and 0xaa must produce identical choices,
witness hashes and output bytes. Existing addresses and actual FDE
extent still delimit the check. Each PC32, PLT32 or GOTPCREL field
receives the signed 32-bit value `destination + addend - field_address`.
Only two BUILD_MODE references use +20. All other addends are −4.
No normalization remains in the final comparison.

* **Common targets.** Unique GOT slots name static helpers. Dynamic
  imports select strlen, memcpy and free. The named unwind jump slot
  and its PLT jump supply the resume stub. Two CString variants have the
  same instruction shape. A disjoint 2,948-byte core open body has a
  named byte-slice conversion at relocation 830, selecting one variant
  and leaving the other for the string property name.
* **Shard maps.** The two DB collectors at `0x5165970` and `0x38b3ad0`
  select the database Arc slot `0x64e20f0`. The one-shard owner collector
  at `0x5162610` selects `0x64e2100`. The database release reaches this
  directory release on both paths. Among 11 compiler-matched vector
  destructors, exactly two lack remaining direct calls or tail jumps.
  Their Arc slots distinguish the two omitted collector cleanups.
  The 1,733-byte bulk helpers independently identify consuming iterator,
  option and partial-cleanup triples. One 124-byte guard has the same
  instruction shape as the shard guard but its outside parent
  `0x524a820` proves a third Arc slot `0x64e21f8`. The reused body only
  fixes layout. It supplies no name for that third pointee.
* **Unwind paths.** Complete outside 351-byte temporary database drops
  are distinguished by proximity to both the open entry and its fold.
  Their family-map clear, close and directory release edges agree.
  Their unwind paths differ from a live Arc release. Shared 214-byte
  map bodies independently identify the EVM navigator and the third
  specialization. Core guards and map drops use the nearest common copy
  of the 834-byte shard navigator. These nearest-copy choices depend on
  locality. Other linker orders remain possible.
* **Properties.** Disjoint compiler matches fix the 958-byte navigator,
  376-byte collector and 206-byte map drop. The local deallocating
  navigator uses a 456-byte leaf, 552-byte internal node and length at
  offset 450. Four contiguous Rust source locations distinguish forward
  and destructive traversal. Of three matching string vector drops,
  one loses all direct callers. The two conversion errors and checkpoint
  path error bind unique length-prefixed formatting strings.
* **Formatting.** Four String vtables give paired write_str and
  write_char methods. Each write_str supplies the reserve edge.
  Shared write_fmt uses the table with the nearest write_str sibling.
  Three identical Error formatter sections use distinct five-byte
  literals. The predictors use adjacency to the Display failure message,
  the TryFromIntError prefix and an outside formatter's repeated Error
  references. These choices remain conditional on code generation order.

## Failed predictions and checks

`initial.json` retains the first failed predictions. The one-shard
collector's comparator made the two-shard sort wrong. Four matching
298-byte driftsort bodies split two per Arc class. Only one GOT slot
lacks a surviving indirect call or tail jump. Its cleanup independently
selects the directory class.

Using the application's String formatter also failed in both owner
producers. The revised choice considers all 63 complete String formatter
copies sharing the same Formatter dispatch. For each outside function
taking a formatter address before a format_inner call, enumerate earlier
direct-call destinations. Of 327 distinct destinations the nearest to
both producers is `0x5b81cc0`. Two disjoint callers at `0x55a72e0` and
`0x55a8820` agree on `0x543c610`, also the nearest formatter to the core
fold. The separate EVM preflight and fold corroborate the analogous local
choice there. The rule was refined after the first mismatch and depends
on compilation locality. The exact prior reports are consulted only in
the subsequent comparison stage of the replay.

`witnesses.json` preserves the graph and candidate sets. `historical.json`
indexes the original comparisons independently of later registry edits.
`comparison.json` records raw compiler and target bytes, previous and
final comparisons, all fields and 15 plausible wrong alternatives.
The resolver rejects missing, duplicate, mistyped and malformed fields,
ambiguous locality and reads of every held entry. Raw equality rejects
a one-byte destination shift at every one of 257 fields. An opcode change
in each of 45 functions fails even under the complete compiler mask.
`placed.bin` contains only the newly placed Rust text in record order.
The comparison establishes these text bytes conditional on a known layout.
It leaves the full dependency graph, source spelling, exception metadata,
complete data placement and a unified node build open.
