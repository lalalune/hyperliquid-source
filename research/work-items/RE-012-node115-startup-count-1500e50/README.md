# RE-012 #3927 | Startup file line count at 0x1500e50

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 80ec0ff75d. Node-runtime startup uses this foundation utility through
the base file interface modeled in the
[height scan](../RE-012-node115-startup-end-height-rebuild/probe/base/src/fu.rs).
The allocation follows the base interface and neighboring command wrapper.
Original crate and function names remain inferred.

Can the Rust line counter call both reconstructed helpers in a single
ThinLTO build and preserve the scan, parse and error paths? The two
callees reproduce their previously placed bodies. The line counter
has a different extent. Only the unmatched caller is newly registered.

## Evidence

All addresses are ELF virtual addresses. [Native instructions](../RE-012-node115-startup-line-count/native/0x1500e50.gnu.txt)
and [data and error contracts](../RE-012-node115-startup-line-count/)
provide the reference. The selector at 0x595b520 calls through slot
0x64e0958 at 0x595bb9c. Its RELATIVE addend identifies 0x1500e50.
No direct calls were found. FDE 0x104aee8 spans 0x1500e50..0x150128b
exclusively, 1,083 bytes, with LSDA at 0x175b68.

The .lz4 suffix check can detour through the once state at 0x64f01d8.
Both paths supply the same original pointer and length to the array
with wc and -l. The [probe](probe.rs) uses a LazyLock to model this
dispatch. Its initializer is a stand-in. The executable refers to
0x1568de0 and the vtable at 0x63fe250 refers to 0x1568980 and 0x155fd80.
The vtable and location storage bytes agree before relocation. Their
pointees, initialization effects and the full process implementation
remain open. No command, probe or captured binary was executed.

## Implementation and comparison

The same build emits the direct shlex join at the 0x1500ed6 call and
the indirect command wrapper at 0x1500f1a through slot 0x64e0960.
[census.py](census.py) checks both object relocation symbols against
the actual STT_FUNC definitions. It reuses the symbol placement rules of
[the join](../RE-012-node115-startup-join-15b0450/) and
[the output wrapper](../RE-012-node115-startup-output-1536720/).
The raw object bodies equal their standalone exports. The 469 and 737
bytes place exactly with 9 and 28 fields. The LSDA bytes and FDE
instructions agree for both. The integrated output FDE loses the four
trailing NOP bytes of the standalone object. These two previously
counted windows receive no additional credit.

The command result feeds split_whitespace, first field selection and
u64 parsing. The 0x64dfc30 slot resolves to the Unicode table at
0x479266. The absent-token, quoting and number errors reach 0x150d950,
0x14cca10 and 0x14ccb10. Output release uses 0x64df4a0 on normal,
error and unwind paths. The decimal overflow branches include the
multiply-overflow classification at 0x1501212.

Two fresh builds agree. [bodies.bin](bodies.bin) preserves the complete
1,093-byte caller object. [census.json](census.json) retains all three
object bodies, RELA records, unwind exports, target hashes and the
1,077-byte temporary-array control. Named array lifetime through the
parse reproduces the placements of the saved path at RSP+0x50, words
at +0x20 and join return at +8. Both builds fail the extent comparison.
No shared mask, aligned byte score or gate change applies.

A separate instruction diagnostic decodes both full bodies. It checks
all 53 internal jumps by destination correspondence, checks fallthrough
outside the three-store schedule, and checks each of 20 external
operands by symbol role, kind, addend and target destination. It checks
remaining instruction bytes directly. Its 271 non-NOP instructions on
each side correspond under these explicit differences.

* The tag store at target +0xab follows the two command stores in the
  object. The disjoint destinations are RSP+0x90, +0x78 and +0x80.
* The quote-error call, move and jump at +0x34e occur at object +0x3c2
  after the return. This affects branch distances. Five target NOPs
  and six object NOPs are excluded from the diagnostic.
* FDE instructions agree after the range and pointer fields. The target
  LSDA has two protected ranges at +0x33b and +0x387, both landing at
  +0x41d. The object covers +0x33b..+0x38f in one range and lands at
  +0x427. The target quote failure between those ranges is outside
  the cleanup region. Unwind metadata remains unequal.

Next recover the build context controlling the quote-error block and
tag-store order. The six caller codegen units and sixteen wrapper units
are probe settings. No original build profile is inferred.

## Reproduce

From repository root, Linux x86-64, fresh output directories. Tool
versions and negative controls are in [offline.log](offline.log).
The locked dependency build comes from the restore directory copy
packet. Use --write with --builds to regenerate the export.

```sh
p=research/work-items/RE-009-node115-restore-directory-copy
d=research/work-items/RE-012-node115-startup-count-1500e50
cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$p/Cargo.toml"
CARGO_TARGET_DIR="$PWD/work/render22" RUSTFLAGS="-C save-temps" cargo +1.95.0 rustc --locked --offline --release -j4 --manifest-path "$p/Cargo.toml" --bin restore-words -- -Ccodegen-units=8
for i in A B; do bash "$d/build.sh" work/render22 "work/integrated24$i"; done
bash "$d/build.sh" work/render22 work/integrated24Ctrlcontrol control
python3 -B "$d/census.py" --builds work/integrated24{A,B,Ctrlcontrol}
python3 -B "$d/census.py"
python3 -B -m unittest tests.test_node115_startup_line_count tests.test_node115_startup_file_height_composition
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Additional integrated comparison at 0x1568de0

RE-012 #3927, same #115 digest and platform. Cache experiment based on
af2f3f58c4. Can the command path retain both placed helpers while
forcing the actual [argument summary](../../../src/node115-base/src/build_mode.rs)
from the same object set? The baseline above isolates the line counter.
The two additional profiles replace its initializer stand-in and use
12 caller codegen units. The cache profile includes that module unchanged.
The order control moves argument acquisition into the loop expression
in a scratch copy and remaps its scratch directory to `order`.

[Replay](argument-cache/verify.py) follows the caller's three references
to one 32-byte cell. Its absolute relocation at +0 names the compiled
initializer, and the native RELATIVE at 0x64f01c0 names the unique
FDE 0x1568de0..0x156971c. Both state words at +24 start at 3. The two
absolute references in the 40-byte Once table correspond in order to
0x63fe268 and 0x63fe270. The Once and unwrap Locations agree including
the source path. Both builds of each profile reproduce the baseline
line-counter body and both placed wrappers. In these profiles the join
object FDE has four additional zero CFI padding bytes. The full LSDA
bytes of both wrappers still agree.

The seven existing helper intervals below are rechecked through these
specific object symbols. They earn no new credit. Placement uses S+A-P
at actual four-byte RELA sites. The compared helper FDE bytes from +12
through the end agree, including padding. No LSDA is referenced by these
seven FDEs. The CIEs and final link remain open.

| ELF VA | Role | Raw equal / extent | Placed equal | Fields |
| --- | --- | --- | --- | --- |
| 0x1568980 | Once vtable shim | 66 / 78 | 78 | 3 |
| 0x155fd80 | Once closure | 66 / 78 | 78 | 3 |
| 0x150caf0 | whitespace trim | 655 / 663 | 663 | 2 |
| 0x156b230 | substring check | 241 / 241 | 241 | 0 |
| 0x153e560 | iterator cleanup | 135 / 143 | 143 | 2 |
| 0x15ebba0 | borrowed display | 15 / 19 | 19 | 1 |
| 0x155c6e0 | owned display | 16 / 20 | 20 | 1 |

The [build-mode](../RE-001-node115-foundation-build-mode/) and
[iterator](../RE-010-node115-exchange-halt/resume-iterator/) comparisons
identified the 2,448-byte candidate. Both it and the 2,502-byte order
control have the same multiset of 54 external reference destinations
as the 2,364-byte native initializer under the recorded symbol and data
bindings. This compares direct calls and RIP operands by destination
and multiplicity. It excludes register calls and does not align either
unequal body. The /cham/ suffix uses addend -3. Two Locations correspond
by role with unequal paths and source lines 54/56 versus 28/30.
The allocator, runtime imports and their implementations remain open.

The exception tables distinguish the candidates. Offsets are relative
to each function start. A zero landing means a listed range without a
cleanup. Absent means no range covers the call's last byte.

| Profile | Args call → landing | First trim → landing | Final trim → landing |
| --- | --- | --- | --- |
| #115 | +0x38 → +0x91b | +0xbc → absent | +0x7db → zero |
| cache | +0x2b → zero | +0xa5 → +0x93f | +0x80b → +0x96e |
| order | +0x3c → +0x9a4 | +0xcc → +0x975 | +0x83b → +0x9a4 |

At 0x1568df6..0x1568e10 the target initializes three accumulator words
before the args call at 0x1568e18. Reordering reproduces the presence
of an Args cleanup, while both compiled trim calls still fall inside
cleanup ranges. Landing presence alone does not prove an unwind occurs.
Next isolate the trim specialization's unwind attributes across codegen
units. Neither initializer receives byte credit or a new registration.

[Raw exports](argument-cache/records.json) contain source and target
bodies, fields, FDEs and exception tables. [Offline results](argument-cache/offline.log)
include length, field, instruction and landing mutations. After preparing
work/render22 above, run from the repository root with the same tools.

```sh
d=research/work-items/RE-012-node115-startup-count-1500e50
for i in A B; do
    bash "$d/build.sh" work/render22 "work/cell25$i" cache
    bash "$d/build.sh" work/render22 "work/fixed25$i" order
done
python3 -B "$d/argument-cache/verify.py" work/{cell,fixed}25{A,B}
```
