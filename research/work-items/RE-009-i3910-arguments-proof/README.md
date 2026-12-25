# RE-009 #3910 · Can the cached argument initializer be rebuilt at its full extent?

**Result.** The Rust compiler emits a 2,364-byte callback. All 2,148 bytes
outside 54 relocation fields agree with Linux x86-64 node #115. Placing those
fields from separate evidence reproduces the whole function at
`[0x1568de0, 0x156971c)`. Eight associated data items reproduce another
274 bytes. The initializer retains its Foundation ownership. Storage uses
the shared argument cache.

- Target file `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Repository reference `ff4f64cdc1ce52546e824625647824f2a264e3a4`.
  [prior.json](prior.json) preserves the full
  [2,399-byte negative candidate](../RE-015-node115-base-build-mode-arguments/).
- All addresses are ELF virtual addresses. The work used static analysis
  and offline builds. Neither the captured node nor a generated probe ran.

## Evidence

A RELATIVE relocation at `0x64f01c0` identifies the callback. The selected
STT_FUNC has 538 instructions and a 0x128-byte stack frame. Of four #115
FDEs with the same length, only this one agrees outside compiler RELAs.
[disassembly.tsv](disassembly.tsv) lists the complete placed function.
[records.json](records.json) gives every field, helper candidate, selected
address, difference offset and call-site range.

[build_mode.rs](build_mode.rs) starts with the executable name, skips
arguments beginning with `--`, and treats an item containing `/cham/`
specially. A final slash there triggers the assertion. Otherwise it takes
the last path component and removes the suffix starting at the last dash.
It trims each retained item, inserts a space per iteration and trims the
result. Intermediate empty items still contribute a separator. Case is
preserved. The two trim calls share the same 663-byte specialization.
Its two lookup references select the same 256 Unicode whitespace bytes as
the compiler's copy. See also [the earlier trim correction](../RE-001-node115-foundation-build-mode/).

## Compiler experiment

The [source](build_mode.rs) and [allocator ABI model](allocator.rs) reuse
independent MIT work from the prior candidate and
[executable name probe](../RE-009-node115-abci-program-label/). The
comparison uses rustc 1.95.0, LLVM 22.1.2, edition 2021, optimization level 3,
overflow checks, 16 codegen units for base, one for the ThinLTO cdylib and
`--emit-relocs`. [compile.sh](compile.sh) records the exact flags.
[trials.py](trials.py) builds the accepted configuration twice in fresh
directories and six controlled alternatives. No Cargo dependencies are
needed for these eight builds.

| Configuration | Bytes | Observation |
| --- | ---: | --- |
| Single needle, import limit 100 | 2,399 | Reproduces prior extent |
| Second needle, limit 100 | 2,383 | Restores order of SIMD loops |
| Single needle, limit 190 | 2,396 | Restores output pointer spill at rsp+0x78 |
| Second needle, limit 190 | 2,364 | All operands and branches agree after placement |
| Open-ended suffix slice | 2,482 | Different frame and extent |
| Change `/cham/` to `/Cham/` | 2,364 | Different immediates at offsets 388 and 440 |
| Insert one source line | 2,364 | Identical text, both build_mode Location records fail |

Source lines were deliberately aligned with `base/src/build_mode.rs`
at line 28 column 13 and line 30 column 26. A second `str::contains`
specialization with the distinct `2>&1` literal controls the compiler's
optimization context. The [shell runner analysis](../RE-002-node115-str-contains-ranged/)
observes that literal elsewhere in #115. The initializer never calls the
extra helper. The explicit range end, neighbor, source padding and LLVM
import limit are reconstruction choices. The original code spelling,
neighbor placement and original build flags remain unknown.

[compiler.py](compiler.py) reads only the build outputs. Both builds
produced identical post-ThinLTO object SHA-256
`30e6f9b0bd1dce076db631f4ff7892daf009333c215ef024d0731e52988b6c7b`.
[compiler.json](compiler.json) includes the unmodified callback bytes,
the linked bytes, RELAs, compiler payloads, helper bodies and unwind
records. The object agrees raw at 2,161 offsets. The cdylib agrees at
2,153 offsets using its own addresses.

The additional [locked allocator check](locked.log) links the same
callback against tikv-jemallocator 0.6.0 using the prior Cargo.lock.
The entire callback object is identical. At that application's link
addresses 2,149 bytes agree and all differences remain in the same fields.
Its malloc and sdallocx functions have 178 and 152 bytes. The target
functions have 194 and 165 bytes. Only the ABI, import roles and target
slot selection are established for these two allocator functions.

## Placement and controls

[verify.py](verify.py) overwrites seven excluded spans in a private copy
of the ELF before placement and rejects reads into those spans. They
cover the function and alignment, unwind index entry, FDE, LSDA and all
new literals. [place.py](place.py) uses the compiler's 23 GOTPCREL,
21 PC32 and 10 PLT32 fields. All are four bytes. The needle uses addend
−3 to address its suffix at +1. All other addends are −4. The placed
comparison masks zero bytes.

- Whole helper FDEs are compared outside their own RELAs. Unique GOT
  slots select nine callees. For the two Display methods, separate
  references at `0x1568b4a` and `0x1564c52` identify copies that share
  the same formatter pad thunk. The nearest matching trim, SIMD closure
  and iterator destructor are chosen among 7, 11 and 11 possible bodies.
  Proximity is a layout hypothesis. Substituting a different copy in any
  of these five roles fails the placed comparison.
- The neighboring executable-name callback supplies three allocator
  references. The iterator destructor reaches the same sized-free slot
  twice. Dynamic records identify memcpy and the PLT for _Unwind_Resume.
  The standalone memrchr helper shares both sysroot Location records and
  its bounds failure target with the inlined search.
- Disjoint string-pool neighbors bound the 23-byte source file name with
  terminator, 6-byte needle, 37-byte assertion and two 16-byte SIMD
  constants. The vectors are attributed to Rust core. The separate
  format load at `0x1636833` selects the five-byte template among
  duplicate strings. The format, existing Locations and shared cell
  receive no additional data credit here.
- [unwind.py](unwind.py) uses sorted neighbors `0x1568d80` and
  `0x1569720` for the 8-byte header entry, and the records for
  `0x1568b20` and `0x1569760` for the 84-byte FDE and 84-byte LSDA.
  It strips four trailing DW_CFA_nop bytes from the compiler FDE,
  resolves the shared CIE and rust_eh_personality pointer, and checks
  all 12 call-site entries and the exception filter.

The held-out replay was developed after inspecting the target. It tests
the stated inputs and choices on this build. It does not establish
uniqueness of source, arbitrary-link placement, recursive equality of all
callee references, runtime behavior or a whole-component milestone.
[offline.log](offline.log) records the exact counts and rejections,
including one bit flipped at each of 2,638 byte positions. No captured
process arguments or private runtime state were collected.

## Reproduce

Run from the repository root. The compiler run used a Linux x86-64 Boat
container, rustup 1.95.0 toolchain, system linker driver, Python 3,
pyelftools 0.33 and Capstone 5.0.7. The replay also passed locally using
the checked-in compiler records. For replay alone use the final three
commands after defining `d` and `tmp`.

~~~sh
set -eu
d=research/work-items/RE-009-i3910-arguments-proof
mkdir -p work
tmp=$(mktemp -d work/arguments-proof.XXXXXX)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
python3 -B "$d/trials.py" "$tmp/build" > "$tmp/build.log"
python3 -B "$d/compiler.py" "$tmp/build" "$tmp/compiler.json" > "$tmp/compiler.log"
cmp "$d/compiler.json" "$tmp/compiler.json"
cmp "$d/compiler.log" "$tmp/compiler.log"
python3 -B "$d/verify.py" > "$tmp/offline.log"
cmp "$d/offline.log" "$tmp/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

For the additional link, use the cached dependencies of the prior
harness. The commands compile the earlier harness and a fresh Rust
application, then inspect the generated files.

~~~sh
p=research/work-items/RE-015-node115-base-build-mode-arguments
bash "$p/build.sh" "$tmp/locked"
bash "$d/locked.sh" "$p" "$tmp/locked" "$tmp/app" > "$tmp/locked.log"
cmp "$d/locked.log" "$tmp/locked.log"
~~~

[build.log](build.log) and [compiler.log](compiler.log) record the
controlled builds. [search.log](search.log) retains the exploratory
diagnostics preceding the final harness. Batches 1–4 and 6 used the
earlier executable harness and batch 5 used cross-target objects. The
numeric columns give byte and instruction counts, mnemonic and operand
alignment scores, then raw equal offsets. Subsequent columns give a
short normalized diagnostic hash, SIMD branch and prologue features.
Those diagnostics ignore branch targets and RIP displacements. Only
the full compiler and placement comparisons above support the result.
