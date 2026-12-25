# RE-009 #3910 · Nine ThinLTO library sections reached from Storage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The nine original Foundation dependency windows at
`033adbcff892e50f49935dc2e744d6922a7ad80b` had 155 masked operands.
Can an independent Rust compilation predict them while hiding all nine
targets at once?

**15,207 of 15,207 text bytes agree with no masks.** The original linked
candidates agreed at 14,679 positions. This resolves 528 differing bytes
inside existing extents. All nine keep their original IDs and owners.
No additional first-party code, function extents, table bytes or milestones
are claimed.

| Entry | Compiler method | Unlinked equal | Prior equal | Final equal | Prior masks | RELAs |
|---|---|---:|---:|---:|---:|---:|
| `0x5c84a40` | std Unix Command spawn | 9,113 | 9,577 | 9,849 | 84 | 235 |
| `0x5c94bb0` | std Command arg | 211 | 239 | 242 | 1 | 10 |
| `0x5c94cb0` | std Command new | 839 | 879 | 885 | 2 | 15 |
| `0x5ca5110` | std fs write inner | 611 | 639 | 657 | 5 | 14 |
| `0x14566a0` | anyhow ErrorImpl debug | 944 | 993 | 1,073 | 22 | 35 |
| `0x262d990` | alloc FromUtf8Error Debug | 189 | 201 | 221 | 5 | 8 |
| `0x5c8afb0` | std Backtrace capture | 369 | 388 | 412 | 7 | 13 |
| `0x5ca7ea0` | std io error bitpacked Repr Debug | 1,063 | 1,150 | 1,237 | 24 | 50 |
| `0x5ca84b0` | std io Error Display | 556 | 613 | 631 | 5 | 23 |

[Incoming instructions](incoming.log) recheck the four Storage and eight
dependency references in the [earlier edge set](../RE-009-i3910-storage-integration/edges.tsv).
`0x150255d` calls the writer. The three command references are a constructor
call, an argument-method load and a direct spawn call inside `0x1535fd0`.
The ninth method is behind the RELATIVE pointer at `0x64375d8`. Loads and
table entries establish static references. Actual dispatch, filesystem
effects and process execution remain untested.

## Method and evidence

[build.sh](build.sh) uses rustc 1.95.0, release optimization, overflow
checks and 16 codegen units. The probe takes function pointers. Retaining
the socket resolver keeps the glibc version parser out of line in the
spawn path. The linker callback saves post-ThinLTO object files only.
`adapter.rs` supplies the global allocator call ABI for this compiler
experiment. It has no allocator implementation to run. The vendored
anyhow 1.0.86 directory is remapped to the diagnostic prefix
`/home/ubuntu/hl/code_Mainnet/z_vendor/anyhow` already visible in the
artifact. This predicts file lengths and path bytes for the formatter
Locations. The path spelling is a build assumption. Rust std, alloc,
core and anyhow retain their MIT or Apache-2.0 terms. New analysis and
probe code are MIT.

[build.log](build.log) pins sources, sysroot and 52 ET_REL inputs.
[The saved export](compiler.json.xz) contains 1,598 sections. It keeps
body hashes, fields and aliases for code, full bytes and frame projections
for the nine roots, and data object contents, order and alignment.
`capture.py` selects each root by its original **unlinked compiler**
digest. `predict.py` receives only the export and an image with all
15,207 bytes overwritten and all nine entries excluded from FDE searches.
It makes the same [predictions](predictions.json) under both zero and
`0xcc` redaction. It uses no previous candidate destinations. Each
instruction field uses the ET_REL addend, including the extra immediate
byte and lock subfield cases. The 132 PC32, 71 PLT32 and 200 GOTPCREL
fields give 183 distinct binding keys. [placed.bin](placed.bin) is
assembled from the new sections plus those computed displacements.

After prediction, [the comparison](comparison.json) replays all 27
historical stages through `tools/byte_progress.py`, matches all nine
full FDE ranges and decodes 3,296 instructions. All 526 local immediate
branches and eight local jump table arms have instruction-boundary
destinations. Capstone 5.0.7 reports a two-byte displacement for
`pcmpeqb` at the anyhow field +699. The verifier requires `66 0f 74 05`,
64-bit addressing, the exact four remaining instruction bytes and the
same decoded effective address. No text bytes are removed.

## Disambiguation

* For code, search disjoint FDEs by complete non-RELA shape. Accept
  direct unique matches with at least twelve fixed bytes. For ambiguous
  shapes, use separately matching callers, linked method tables or
  ordered compiler neighbors. All usable same-symbol observations must
  agree. Check GLOB_DAT, RELATIVE and PLT bindings in their own sections.
  The 15-byte cleanup with eleven fixed bytes additionally needs its
  exact tail edge to the independently placed io Error drop.
* A Debug thunk has 124 same-shape candidates. Its GOT edge to the
  assigned Repr root selects one. The integer assertion helper's
  vtable method and shared assert failure call distinguish six candidates.
  The repeated spawn Location follows a unique 24-byte descriptor.
  Two byte-sized caches lie inside an aligned 16-section BSS sequence.
  Fifty independent observations cover twelve members of this block.
  Removing the argument reader omits ARGC, predicting the wrong end
  anchor by eight bytes. Cache contents remain dynamic.
* The formatter at `0x41d5020` has the same fixed bytes as `0x262d990`.
  Two occurrences of `FromUtf8Errorbyteserror` and two adjacent pairs
  of method tables survive. The ordering rule pairs each with the
  corresponding incoming cell and ordered outgoing methods. All five
  references in the second formatter independently select the upper
  group. The hidden first formatter selects the lower group. Both
  alternatives remain in the report.
* In anyhow, the iterator Location and distinct file and line anchors
  bound the table run `0x63f7178..0x63f7270`. The two indent tables,
  repeated string errors and Display shims would otherwise be ambiguous.
  The sole adjacent pair of trim and replace helpers, and the sole
  contiguous compiler literal run beginning at `0x45b65a`, settle the
  other repeated values. Two method destinations inside the String
  writer table are excluded as placement witnesses and checked only
  afterwards.
* The unique Display lengths are followed by the 42 relative string
  offsets, then the Debug lengths. Seven length copies and four
  value-equivalent Debug pointer tables exist. The independent
  `fs::write` Location identifies the following absolute table. Every
  one of the 84 string cells is checked against the compiler payload.
  Four Debug tables appear consecutively. The mergeable four-byte
  labels have one aligned occurrence each in the interval bounded by
  thirteen observed same-class constants.

These layout arguments assume that the stated local groups retain
order and alignment and that the two UTF-8 copies use distinct private
data. They are tested on this artifact only. The comparison cannot
identify a unique original Cargo graph, Rust type substitution or
linker policy. See earlier [spawn](../RE-001-node115-utils-two-word-fastpath/spawn-parent/),
[backtrace](../RE-001-node115-utils-two-word-fastpath/backtrace-dispatch/),
[command](../RE-001-node115-part-foundation-19-proof/) and
[error-table](../RE-005-node115-accessor-parent-traits/) findings.
The new compilation places the entire field set, including the earlier
[partially linked](../RE-002-node115-thinlto-constant-references/) fields.

## Controls and limits

Each one-field destination shift, nine truncations, nine opcode changes
and 26 real alternate assignments fail exact comparison. All eight
LSDA records agree over the parsed 643 bytes. The UTF-8 formatter has
no LSDA. Eight primary frame comparisons agree including CFA padding.
The anyhow frame has four additional trailing DW_CFA_nop bytes in
the node. The two-CGU control reproduces its full frame and the same
1,073-byte unlinked section. No control supplies text to a prediction.

[Alternate compiler records](variants.json) retain the 10,681-byte
spawn and 641-byte write when other users are removed, the ARGC omission
and the 1,039- and 1,066-byte anyhow sections at one and four CGUs.
The primary String writer methods have lengths 108 and 270 where the
ELF has 97 and 259. At one CGU their nonfield bytes and unwind agree,
with three total helper operands still excluded from that separate
comparison. Their bodies, downstream allocator behavior and transitive
link closure are outside these nine windows. No node, probe, network or
chain execution was used.

## Offline reproduction

From the repository root, with the authenticated artifact, Python 3.12
and Capstone 5.0.7, run the following checks. The first log line records
local versions.

~~~sh
p=research/work-items/RE-009-i3910-thin39
python3 -B "$p/verify.py" >work/thin39-offline.log
diff -u "$p/offline.log" work/thin39-offline.log
python3 -B "$p/incoming.py" >work/thin39-incoming.log
diff -u "$p/incoming.log" work/thin39-incoming.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

For fresh compilation, use Linux x86-64 with the installed 1.95.0
toolchain and a new scratch directory. The original builds used one
CPU at nice 17 on existing Boat 09. The alternate profiles run serially.

~~~sh
p=research/work-items/RE-009-i3910-thin39
out=$(mktemp -d work/thin39.XXXXXX)
nice -n 17 bash "$p/build.sh" "$out/primary" >"$out/build.log"
nice -n 17 bash "$p/controls.sh" "$out/alt"
python3 -B "$p/verify.py" --objects "$out/primary/objects" --variants "$out/alt" >"$out/fresh.log"
diff -u "$p/fresh.log" "$out/fresh.log"
~~~

[Offline replay](offline.log), [fresh ET_REL replay](fresh.log),
[alternate object digests](variants.log) and [source hashes](MANIFEST.sha256)
cover the bounded checks. The optional `--propose DIR` validates the
frozen prior rows against the named git revision before writing a local
replacement sidecar. It does not update any registry.
