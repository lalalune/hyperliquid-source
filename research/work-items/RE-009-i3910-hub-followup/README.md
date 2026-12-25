# RE-009 #3910 · Immediate references of the two Storage hub constructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All node and probe ELF files were read as data. No captured or reconstructed
application was run. All offsets after a caller address are decimal.

## Result

Can the remaining calls in the [hub reference audit](../RE-009-i3910-hub-reference/)
be linked to matching Rust helpers in the same executable as each caller?
All five divergent references now agree under the unchanged audit
and its stronger method-table replay. Each selected row comes from one real
native link. The two constructors were built separately.

| Caller | Bytes | Raw compiler equal | Raw link equal | Previous accepted | Now accepted | Writable fields | Other |
|---|---:|---:|---:|---:|---:|---:|---:|
| `0x38b3ad0` EVM | 1,212 | 1,024 | 1,022 | 43/49 | 46/49 | 3 | 0 |
| `0x4e33ef0` core | 949 | 778 | 782 | 38/44 | 40/44 | 4 | 0 |

The selection preserves all 81 previously accepted fields and the seven
writable references unchanged. It accepts 86 of the 93 fields across both
callers. Objects and links match all 1,789 caller bytes outside the 93
four-byte compiler relocations. The previous placed bytes compare equal
at all 2,161 positions. That is a consistency check on existing placements.
The number of recovered windows, data placements and completed component
gates stays unchanged. The original 97-window audit with the four previous hub records
still has 24 windows and 5,825 bytes passing every reference check after
substituting these two updates.

## What changed

- **EVM +107** reaches the String writer table at `0x646ea90`. Its four
  relocation-backed pointers at 0, 24, 32 and 40 resolve respectively to
  `0x38f6c70`, `0x37be4d0`, `0x37be3c0` and `0x44dcd70` in #115.
  The write methods both reach the same 142-byte reserve helper at
  `0x43bd910`. The previous link used 127 bytes. Keeping a second stable
  sort of two-word pairs in the EVM probe reproduces both matching reserves.
  [The profile](project_hubs.py) takes its typed function pointer with
  `black_box`. This models compiler context. It does not establish a second
  sort on the live path.
- **EVM +282** reaches the 335-byte one-shard map fold at `0x37befd0`.
  The previous 250-byte body opened directly into the Arc's data area.
  Disabling LLVM's `memcpyopt` in the EVM library preserves the separate
  88-byte open temporary at `rsp+0x70` and its copy into the uncommitted
  Arc at `rsp+8`. The resulting frame reserves 200 bytes. This agrees with
  the [native fold study](../RE-009-node115-native-hub-fold/), now in a
  link with the complete 1,212-byte caller.
- **EVM +1,011** reaches the 298-byte stable driftsort at `0x36e4490`.
  The probe already copies an immutable handle map and checks each
  cloned Arc for pointer identity. Iterating over its ordered keys and
  values separately with `keys().copied().zip(values().cloned())`
  instantiates the same map under a different iterator context. Both
  traversals have the map's exact length and the same key order. The
  constructor stays unchanged. All 48 other fields survive this change
  intact. The compiler now elides the 48-element minimum test on the
  heap path, where the scratch request already exceeds 256 elements.
  The normal return deallocates the scratch buffer at `0x36e4572`,
  through `0x64df4a0` to `0x635de30`. Unwinding calls the vector
  destructor at `0x36d0160` from `0x36e45a7`, then resumes at `0x36e45af`.
  The replay decodes all eight #115 sort calls into `target_calls`.
  They describe the target's next level of calls only.
- **Core +302** reaches the 370-byte tree collector at `0x5165970`. The
  previous 369-byte version used a direct sort call. The new build emits
  the expected GOT call starting at offset 311 with its field at 313.
  The probe now exposes the existing core body through the same sibling
  library and entry point arrangement used for EVM. Its library uses 16
  codegen units. The core probe's native database allocation and 1,024
  likely-branch weight remain in the separate handles crate.
- **Core +898** reaches the 46-byte unpublished Arc cleanup at
  `0x4e523b0`. It tests the core home discriminator and the empty string,
  releases the buffer when necessary, then tail-jumps at offset 41 to
  `0x524ea80`. The previous 246-byte version inlined map cleanup. A small
  separate Rust module in the handles crate now also instantiates an
  Arc-owned map and a map rebuild from cloned handles. These additional
  library functions model available monomorphizations. The binary does
  not identify the original source modules or the compiler options.

## Remaining limits

The [one-shard constructor](../RE-009-node115-evm-hub/) supplies one
entry, so the generic sort's heap path need not run for that input.
This comparison covers the compiled helper, including its unwind path.

Six fields still reference the inferred build-mode cell at `0x64f01c0`.
Two use its base and four add 24. One further field addresses the
inferred static configuration at `0x64f06c0`. The linked symbols and
writable sections agree. The contents of `.data` in the file do not
establish the values after initialization. The probe inherits the
previously calibrated directory unwrap at `db/src/db_hub.rs` line 25,
column 38. The remaining transitive graph, original source layout, native
storage behavior and whole-node link are outside this comparison.

## Controls and comparison boundary

[The replay](verify_hubs.py) pins the original checker, hub probe,
previous records, frozen audit and node digest. It verifies the 35 prior
probe and checker inputs and all 11 link capture hashes in the build log.
It runs the unmodified hub inspection on each selected link and rechecks
all relocations, destinations and classifications. Every previously
accepted field must match its prior record exactly. Each complete row
comes from one link. Method tables mask only their relocated
eight-byte pointers, then check the pointed-to code separately. Code
uses only the four-byte offsets returned by the Rust objects.
[The helper check](helper_frames.py) also records compiler object bytes
and compiler and linked unwind for each new matched code reference and
both reserve calls. All five distinct helpers have equal compiler, linked
and target unwind, as do the two callers. Counting the reserve helper
once gives 1,191 helper bytes with 32 four-byte fields. The raw compiler
objects agree with #115 at 1,072 positions and the linked bytes at 1,073.

| Helper | Raw compiler equal | Raw link equal | Four-byte fields |
|---|---:|---:|---:|
| Reserve `0x43bd910` | 130/142 | 132/142 | 3 |
| Fold `0x37befd0` | 309/335 | 308/335 | 7 |
| Driftsort `0x36e4490` | 268/298 | 269/298 | 8 |
| Collector `0x5165970` | 326/370 | 325/370 | 12 |
| Inner drop `0x4e523b0` | 39/46 | 39/46 | 2 |

The rejected Rust builds retain the following counterexamples.

| Private build | Observed reason for rejection |
|---|---|
| `retalign` | A 16-byte-aligned open return gives a 335-byte fold, with 77 mismatched bytes outside fields. |
| `lmemlxipsccp` | The two reserves agree but tree insertion at +468 regresses from 1,733 to 1,726 bytes at `0x3577e30`. |
| `lmemlinline275` | The generic table check accepts the row. Following the two calls independently rejects 298-byte reserves against 142. |
| `lmem` | The fold agrees but both writer methods retain the old 127-byte helper. |
| `lmemsortpair` | A single map iteration gives a 302-byte driftsort with the 48-element minimum test and a destructor on both paths. |
| `siblingcopycgu8` | The second map consumer with eight codegen units gives a 547-byte collector. |
| `siblingcgu16` | The collector agrees while the unpublished Arc cleanup remains 246 bytes. |

The replay rejects 93 changed linked operands, 279 row edits, five
false promotions, five substitutions of an earlier linked field, six
damaged helper bodies, six altered compiler unwind records, six paired
edits to both compiler and link unwind and all 22 controls across the
two frozen audits. The two reserve paths deliberately test the same
helper twice.

## Reproduce

Run from the repository root with the pinned node present.

```sh
p=research/work-items/RE-009-i3910-hub-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify_hubs.py"
```

A fresh Linux build needs Rust 1.95.0, the offline dependencies and
RocksDB prerequisites. Use an unused scratch path. The optional
`NATIVE_LIB_DIR` may point at the checkpoint build's native archives.
Their recorded digests appear in [build.log](build.log). Without that
setting the script builds both archives from the checkpoint manifest.
Cargo metadata resolves the vendored shlex path in the private lockfiles,
then Cargo builds offline and locked with one job. [The wrapper](profile.sh)
precedes the original hub wrapper in private scratch. It keeps the prior
source remapping, parent helper profile and real RocksDB link.

```sh
p=research/work-items/RE-009-i3910-hub-followup
nice -n 17 bash "$p/build.sh" "$PWD/work/i3910-hub-followup"
```

[The selected rows](records.json), [full comparisons](comparison.json)
and `captures.json.gz` preserve the accepted and rejected links. The
[offline log](replay.log) records the integrity replay. A separate
[comparison log](fresh.log) verifies the individual files from the same
11 links against the archive with `--fresh`. The clean build log replaces
scratch path prefixes with `$WORK`. Linked addresses
and raw linked counts can vary by path. The [earlier ten-link run](initial.log)
stopped at the pinned hash of the previous hub replay script. Its private
copy predated the historical record-path adjustment. Restoring the pinned
file and repeating the static check on the same ten links passed.
Both attempts appear in that earlier log. The 11-link build also pins
the matching comparison file for those historical inputs. A fresh build
must reproduce the compiler bytes, helper comparisons, selected records and unwind.
