# RE-007 #3920 · Which set does Main read at the open-interest cap?

Component `dex-registry`, Linux x86-64 node #115 only,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original checkout `3cd8446c63d55ccd4a9908f5bf4388fc25984a79`.
Shared checkout rechecked at `3483a634ba9cdf32ecf21f2831f5073bf8270604`.
New probe and analysis under MIT. Dependencies retain their licenses.

## Result

**Both Main readers select a set whose copied-byte element expects
`tuple struct Perp`.** Replacing the batch 10 probe's `BTreeSet<usize>`
with `BTreeSet<Perp>` preserves the unlinked Main and lower set reader
byte for byte. It changes the lower copied-byte visitor from 425 to
564 bytes and reproduces its actual error path. A second partition of
the same typed Rust also reproduces the upper 2,126-byte reader and
364-byte visitor. All ten bodies from Main through the two diagnostic
methods match at the recorded placements, with 24,259/25,768 raw bytes,
24,176/24,176 outside 398 four-byte fields.

The [batch 9 callee review](../RE-007-node115-dex-registry-batch9-callees/README.md)
left a generic-path correspondence between 0x1ab1a90 and 0x49ce8a0.
The [archived metadata observations](../RE-007-i3920-dex-metadata-reader/README.md)
and `src/dex-registry/src/metadata_reader.rs::usize_set` already describe
the binary input behavior for the lower copy. This packet resolves which
compiled type projection explains the two different set callees, the
four references from Main and both linked Expected methods. It makes
no new claim for the prior behavioral observations.

## Evidence

All addresses are linked ELF virtual addresses. Ends in [records.json](records.json)
are exclusive. The verifier decodes header entries and actual FDE lengths,
checks full compiler STT_FUNC sections and follows the exact object symbols
across units before comparing placements.

| Role | Lower VA | Bytes | Upper VA | Bytes |
|---|---|---:|---|---:|
| Main visitor | 0x1a568d0 | 10,063 | 0x4956f90 | 10,063 |
| Set MessagePack reader | 0x1ab1a90 | 2,310 | 0x49ce8a0 | 2,126 |
| SeqVisitor over copied bytes | 0x1849960 | 564 | 0x4820aa0 | 364 |
| Element over U8Deserializer | 0x24060a0 | 114 | 0x5380020 | 114 |
| Expected method | 0x2420840 | 25 | 0x53d59d0 | 25 |

* Calls at 0x17b93bf and 0x4790d1f enter Main. The field switch at
  0x534520 or 0x83c444 selects +0x85b for index 3. A duplicate branches
  to +0x212e. Both the missing and duplicate paths reference
  `assets_at_open_interest_cap`. Map calls at 0x1a57153 and 0x4957813
  and sequence calls at 0x1a585bf and 0x4958c7f clear EDX. Both source
  RELAs (+0x884 and +0x1cf0) select one set definition per build.
* Four tables at 0x533da4, 0x83bcc8, 0x54f6b4 and 0x85ccf0 reproduce
  all 1,454 PC32 cells from the compiler's text references. The two
  set tables route marker 0xc4 to +0x3da and +0x374. After the length
  check the reader advances its cursor past the payload. With DL zero,
  calls at 0x1ab202a and 0x49cee13 pass the copied-byte iterator.
  The ordinary element path instead uses slot 0x64dfeb0 to 0x14b7aa0.
* A nonempty iterator passes its first byte in ESI at 0x1849a03 or
  0x4820af6. Both scalar helpers reference the same 30-byte invalid-type
  format at 0x44f07a. Their 32-byte zero-size, alignment-one Expected
  vtables at 0x642eb58 and 0x64a5f60 match before dynamic relocation.
  An object R_X86_64_64 at +24 names each Perp method. The corresponding
  RELATIVE addends select the methods above. Each passes 17 bytes at
  0x7a02c8 to the formatter.
* The [lower Oid template](../RE-001-node115-residual-book-set/bodies.bin)
  at offset zero and [upper Oid template](../RE-010-i3919-exchange-state-readers/bodies.bin)
  at offset 83,700 equal the new unplaced sequence sections exactly.
  Their shape cannot determine the element. Substituting real Oid methods
  0x24202e0 or 0x5942210 fails the vtable binding and the non-relocated
  length byte at method +19. Those methods pass 16 bytes at 0x456840.
  The name and newtype behavior are supported. The private declaration
  and the exact scalar type behind Perp remain inferred.

## Implementation and comparison

[build.py](build.py) pins the MIT [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/)
(tree `57e91ce9b22f80b660fb485142bc06f693b09b9b`) by file contents.
It keeps the DEX JSON and MessagePack consumers, narrows exercise_all to
dex::run and uses the [allocator ABI](../RE-001-node115-l1map-sampler/jem.rs)
in the object-only driver. It removes the unused native allocator closure
from the scratch lock. The inherited allocator-api2 model remains.
The 24-unit control keeps dex.rs unchanged. In the two typed configurations
[perp.rs](perp.rs) supplies the newtype. Both the field and the by-value
set consumer use it. The 24-unit build retains an inline search and
calls VacantEntry::insert_entry at 0x26dbd40. The three-unit build
calls BTreeMap::insert at 0x51d4920. These partitions are reproduction
conditions. No original unit count is inferred.

[Validation log](validation.log) covers two independent build directories.
[verify.py](verify.py) compares all 22 distinct Main path targets,
29,963 target bytes. Two raw-equal, sixteen placed-only, four unmatched.
The 18 qualifying functions give 25,666/27,283 bytes raw and all 25,575
outside 427 RELAs. The ten above are included once. The report's `rela`
rows give offset, ELF type, signed addend, observed base and symbol.
Only PC32 (2), PLT32 (4) and GOTPCREL (9) four-byte operands are placed
using S + A − P. GOT and PLT bases denote slots and stubs. Crate and
LLVM hash suffixes are normalized only in the recorded symbol descriptions.
A relocated checkout shortened a Rust v0 crate hash from eleven to ten
base-62 digits and shifted backreferences to later characters in that name.
The display formatter rebases those references to eleven-digit widths before
dropping the hashes. Object lookups still use the full original names. Both
builds must agree on the reports including the source bytes and fields.
The initial export observes base addresses from #115. Default replay
uses frozen assignments, independently checking the stated object edges,
switches, literals and slots. This is conditional placement. It does
not predict global linking or close all other referents.

[Cases](cases.rs) runs the corresponding Rust library with the system
allocator. The 18 pinned synthetic Main observations comprise both
envelopes, duplicate and unsorted sets and all 14 um-oiset rows. The
slice and stream decoders agree on the projected set or error. The
stream also agrees on consumed length. Empty bin succeeds. Bin3 with
09 01 09 consumes all 27 record bytes and rejects 9 as the first element.
For every single-byte payload, usize accepts the binary singleton,
Oid rejects with the wrong name and Perp rejects with the linked name.
All 256 ordinary one-element arrays succeed for Perp. This sweep extends
the boundary checks in Rust only. It adds no captured runs. Corruption
results in the log include one bit per placed target byte, changed and
omitted RELAs, short/long extents, source boundary bytes and cross-copy
redirects.

## Reproduce

From repository root on Linux x86-64 with Python 3.14.10, pyelftools 0.33,
Capstone 5.0.7, Bash and Rust/Cargo 1.95.0. Use two fresh run names.
The locked offline builds use one job, Rust 2021, release opt-level 3,
overflow checks, ThinLTO, import limit 70, v0 names and vendored serde
1.0.229 and rmp-serde 1.3.0. [capture.sh](capture.sh) retains only the
library's post-LTO objects and suppresses the driver link. Only the
independent Rust fixtures run. No node, visor, network or chain access.

~~~sh
set -eu
p=research/work-items/RE-007-node115-i3920-step2-a
w=work/i3920-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p "$w"
for run in replay1 replay2; do
    python3 -Bu "$p/build.py" "$run" > "$w/$run.log"
    CARGO_HOME="$PWD/$w/$run/home" cargo +1.95.0 clean --offline --manifest-path "$w/$run/probe/Cargo.toml" --target-dir "$w/$run/probe/target"
done
cmp "$w/replay1.log" "$w/replay2.log"
python3 -B "$p/verify.py" replay1 replay2
~~~

Original run names were cleanA and cleanB. The initial report was exported
with `python3 -B "$p/verify.py" cleanA cleanB --emit`. No current HEAD
or catalogue assertion is needed. The coordinator handles repository checks.

## Limits and status

The lower enum is 518 vs 661 bytes. Lower dying_next is 850 vs 834.
Upper insert is 1,814 vs 351. Upper dying_next has 834 bytes but 129
differences outside fields. These are failures of this joint probe.
The separate 12,322-byte Hip3 variant control reproduces the old
1,893 and 1,892 differences outside fields at 0x1c31270 and 0x4ae7bd0.
No byte credit for those comparisons. Next isolate upper insert inlining
while preserving the 364-byte visitor. No claim about unwind identity,
other state fields or behavior beyond the tested cases.

The live root and shards have 583 first-party DEX rows and 696,237
bytes. All 22 selected targets already have rows across DEX, foundation
and assets. The [approval guard](../RE-010-dex-approval-search/README.md)
and its [error path](../RE-010-dex-panic/README.md) are already covered.
The earlier i3920-pair-a constructor and i3920-pair-b reserve unwind
work are separate. No new candidate rows, shared source edits, gate
changes or PR submission. Hosted PR counts were unavailable offline.
