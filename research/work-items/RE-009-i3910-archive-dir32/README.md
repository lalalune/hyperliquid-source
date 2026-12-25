# RE-009 #3910 | Foundation file line count, 0x1500e50

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The historical #3910 list included this function. The registry now assigns it to
Foundation as `node115-i3927-startup-count-1500e50`. Keep that owner, ID and
half-open extent `[0x1500e50,0x150128b)`. The Rust reconstruction consumes the
argument cache on the `.lz4` branch, quotes a filtered command containing
`wc`, `-l` and the path, obtains shell output, splits on whitespace and parses
the first word as a u64. An empty output produces a diagnostic with the path.
The observed bytes constrain this reconstruction without establishing unique
source text. No probe or captured executable was run.

| Evidence | Function bytes | Result |
| --- | ---: | --- |
| RE-012 startup count, tracked at f38c59b014 | 1,093 | Ten bytes longer than the complete target FDE |
| RE-009 Dec 24 line count, registered at 0545c8581e | 1,083 | 1,003 fixed bytes equal, 1,007 raw bytes equal, 20 unplaced fields |
| Filtered shell build with placement here | 1,083 | 1,083 raw bytes equal with zero masks |

The in-place replacement adds 76 raw-equal bytes over the newer row. The six
data proposals add 160 raw-equal bytes. This gives no extra function count,
Storage ownership, helper credit, execution result or component closure.
The upstream comparison in `offline.log` inspected changed registry shards
from f38c59b014 through a2b37a925c. Only the normalized Foundation row
intersected these extents. The two older evidence packets remain reproducible.
`prior.json` records the two prior rows. The replacement's `prior_candidate`
is the normalized row verbatim. The historical 1,093-byte entry precedes it.
`registry.py` exercises all three states in memory and separately rejects a
changed predecessor hash, a moved mask pointer and an overlapping data entry.

## Compiler and linked calls

`generate.py` combines the file counter and its `Shell::output` and diagnostic
helpers with the filtered renderer in RE-009-i3910-shell-reference. Rust 1.95.0
builds the base crate with five codegen units and the app with 256, ThinLTO,
optimization level 3, overflow checks and v0 names. The existing registration
lock supplies the release graph, including the native jemalloc archive. The
probe imports vendored shlex 1.3.0 and anyhow 1.0.86. Both independent builds
use real allocator definitions. Only the older unfiltered controls in
`build.py` allow unresolved symbols, as in the original experiment.

`compiler.py` reads the generated ELF objects without opening #115. It exports
the full symbol, zero relocation fields, direct callee templates, referenced
literals, initial static layout and unwind records. Two independently prepared
dependency builds and a repeat produced the same `compiler.json` digest
`f53c5810e5051ba8bf50820dc9729d6fded8d0caccfaf27c4c7a842a2ba461de`.
The linked images and archive hashes vary across scratch directories.
`linked.py` follows all 20 fields in each linked x86-64 PIE and checks the
linked definitions, GOT, import and data against that build's symbols and
compiler export. The four `*.linked.json` files preserve those observations.
The six historical rebuilds in `trials.tsv` include a separate 1,093-byte
counterexample with a different hash from the original RE-012 function.

All three joined profiles emit the same unplaced counter. Five base units give
the target's filtered 469-byte `Quoter::join` and 737-byte `Shell::output`
outside their own compiler fields. Ten give a 469-byte join with different
fixed bytes. Twenty give a 428-byte inner join. These two negative compiler
exports are retained. Checking the caller in isolation would miss both.

## Placement and limits

`layout.py` removes the parsed subject frame, resets the frame cache and
erases all seven proposed intervals together before solving, once with 00
and again with cc. The predicted bytes and supporting decisions must agree.
Only after placement does `replay.py` compare the intact artifact, original
counter, predecessor frame, and classifications in `references.json`. A
fresh `--build` also reruns the reference classifier on the linked build's
objects. `records.json` includes the external instruction witnesses, candidate
lists, all final operands and the raw comparisons.

* An indirect call from 0x1563bc0 through GOT 0x64e0958 supplies the entry.
  Every witness instruction is decoded within a separately registered FDE.
  PC-relative fields are written as S + A − P. GOTPCREL selects the unique
  relative slot. The unwind import is selected by its JUMP_SLOT and PLT entry.
* The filtered join, output and Once call have unique complete FDE matches
  after removing compiler relocation fields. For the repeated bodies, other
  path-formatting operations in 0x1500b90 and 0x1502da0 resolve Display
  (44 candidates). File diagnostics in 0x1500b90 and 0x15022a0 resolve
  format_err (14). Quoting sites in 0x15028f0 and 0x1502da0 resolve
  QuoteError (6). The parser at 0x150d330 resolves ParseIntError (7).
  The choice relies on sharing those definitions with the outside callers.
* The arguments accessor at 0x1560a40 supplies the 32-byte cell at 0x64f01c0,
  its state at +24, the Once table and the location. Both the argument and
  executable-name caches have identical pre-relocation bytes. Their distinct
  callbacks matter. The registered argument callback is 2,364 bytes at
  0x1568de0. The projection emits a 1,054-byte callback. This build therefore
  proves the operand and initial layout only. The separate arguments-proof
  packet owns the full callback reconstruction.
* The existing whitespace map supplies a distinct 256-byte anchor.
  The two consecutive compiler sections for `wc` and `-l` fill the interval
  between `remove_dir` and the independently referenced `zip_inner_retry`.
  The diagnostic fills the interval between the terminated hyper-fork path
  referenced from 0x63fb870 and a format referenced from 0x1536720.
  These predictions assume the observed neighboring linker order and tight
  packing. The rest of the linker layout is outside this result.
* The sorted PC rank 1,767 supplies the search entry. Neighbors 0x1500d20
  and 0x1501360 bound one whole FDE and one LSDA. The compiler CIE resolves
  to the shared zPLR record at 0x103d604 via Rust personality slot 0x64efa28.
  The unwind walk covers 276 instructions, 15 CFA advances and 10 calls over
  five call-site intervals. Two sites use the cleanup at +0x41d. There are
  no actions. The shared CIE and outside anchors carry no new data credit.

| Section | Address | Bytes | Source |
| --- | --- | ---: | --- |
| .rodata | 0x4659f2 | 2 | Command |
| .rodata | 0x4659f4 | 2 | Switch |
| .rodata | 0x442df6 | 32 | Complete terminated diagnostic format |
| .eh_frame_hdr | 0xba2184 | 8 | Sorted index pair |
| .eh_frame | 0x104aee8 | 84 | Packed FDE |
| .gcc_except_table | 0x175b68 | 32 | Compiler exception table |

The field classes are seven code, five data, one location, three writable
cell and four symbol references. Three symbol references use the registered
native sdallocx entry at 0x635de30. Its 165-byte body differs from the
152-byte probe implementation. The fourth names the imported _Unwind_Resume.
This result leaves native body equivalence, runtime cell contents and full
transitive behavior open.

The 1,367 rejects in `controls.json` include one single-bit mutation at each
byte, wrong extents, shifts, all 20 field mutations hidden by normalization,
67 same-shape alternatives, reversed arguments, two wrong join builds,
misaligned witnesses and three bad dynamic relocation addends. The older
negative runs are preserved separately in `offline.log`.

## Replay from the repository root

Use this integration tree with its sibling evidence packets and the verified
node artifact. Static checks used Python 3.12, Capstone 5.0.7, pyelftools 0.33
and NumPy. The manifest covers this packet. The input list records the older
harness, compiler inputs, vendor sources and comparison files. The live
registry is rechecked on each run.

```bash
set -euo pipefail
p=research/work-items/RE-009-i3910-archive-dir32
d=research/work-items/RE-009-i3910-storage-dec24-file-line-count
s=research/work-items/RE-009-i3910-shell-reference
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/inputs.sha256"
python3 -B "$d/verify.py" --self-test
python3 -B "$d-unwind/verify.py" --self-test
python3 -B -m unittest tests/test_storage_i3910_dec24_file_line_count_115.py
nice -n 17 python3 -B "$p/replay.py" --self-test
```

For fresh builds use Linux x86-64, Rust 1.95.0, binutils, a C toolchain and
an offline Cargo cache populated for the registration-retry lock. The
initial missing rand 0.8.5 archive was supplied from a local public crate
cache and checked against its lock digest. These commands continue in the
same shell. Only the scratch output is written.

```bash
w=work/replay-3910-foundation-count
mkdir "$w"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0 RAYON_NUM_THREADS=1
for dep in deps fresh; do
  nice -n 17 bash "$s/prepare.sh" "$w/$dep"
done
for n in 5 10 20; do
  nice -n 17 bash "$p/joined.sh" "$w/deps" "$w/joined$n" "$n"
done
nice -n 17 bash "$p/joined.sh" "$w/fresh" "$w/joined5repeat" 5
for tag in joined5 joined5repeat joined10 joined20; do
  nice -n 17 python3 -B "$p/compiler.py" "$w/$tag/objects" > "$w/$tag.compiler.json"
  nice -n 17 python3 -B "$p/linked.py" "$w/$tag/app" "$w/$tag.compiler.json" > "$w/$tag.linked.json"
done
cmp "$p/compiler.json" "$w/joined5.compiler.json"
cmp "$p/compiler.json" "$w/joined5repeat.compiler.json"
for tag in joined10 joined20; do
  cmp "$p/$tag.compiler.json" "$w/$tag.compiler.json"
done
nice -n 17 python3 -B "$p/replay.py" --self-test --build "$w/joined5" \
  --build "$w/joined5repeat" --additions "$w/additions.json"
nice -n 17 python3 -B "$p/registry.py" "$w/additions.json"
for tag in main repeat; do
  nice -n 17 python3 -B "$p/build.py" "$w/$tag"
done
for tag in neg_cold_message neg_return neg_split neg_inline_new; do
  nice -n 17 python3 -B "$p/build.py" "$w/$tag" --control "$tag"
done
python3 -B "$p/trials.py" "$w"/{main,repeat,neg_cold_message,neg_return,neg_split,neg_inline_new} > "$w/trials.tsv"
cmp "$p/trials.tsv" "$w/trials.tsv"
```

`linux-build.log` records the build, search and counterexamples. The raw
predecessor, linked classification, isolated byte-progress load, upstream
comparison and unit checks are in `offline.log`. The generated proposal is
one replacement plus six new data records. The replay leaves shared
registries untouched.

## Later verifier selection

Commit `9193e3b4d1` selects between additional records in the imported
verifier's main routine. Replay here calls only `check(target, record)`
after placement. Its complete function text has unchanged SHA-256
`06afc955872be19b1b6b37ddeff30774d60f718d218eb6faf455d53f9a1e761d` under Python 3.12
`ast.get_source_segment`. The input file now pins the current verifier.
The preceding verifier digest was `3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a`
and the preceding 97-file list was `7493efc311f74be4525a8126a80130e0f5e9ca283874e081bf4ca0b1e794f3c2`.
No compiler record, predicted byte or target was changed by this update.
