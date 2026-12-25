# RE-009 · #3910 · PROGRAM callback and initial binding

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static verification throughout. No captured or generated program was run.
The callback and cell retain node-runtime ownership.

The [earlier callback](../RE-009-node115-abci-program-label/README.md)
qualified at 293/331 raw and 291/291 fixed bytes. The
[registered PROGRAM object](../RE-009-i3910-static-data/README.md)
already verifies the file-backed state. This replay rebuilds the same
Rust cell and its local code, links each field independently of the
selected bodies, and validates the complete dynamic binding. The old
unplaced comparison and its negative results remain reproducible.

| Comparison | Result |
| --- | --- |
| `0x15689d0..0x1568b1b` executable label | 331/331 after eight GOTPCREL and two PLT32 fields |
| `0x1569f30..0x156a001` local I/O error drop | 209/209 after four GOTPCREL and one PLT32 |
| Two FDEs with complete augmentation and CFA | 84/84 each |
| Two search pairs and two aligned exception sections | 16/16 and 36/36 |
| `0x64f0190` initial cell | 32/32 |
| `0x15fb88` RELATIVE record for the cell | 24/24 |

## Source and decisions

[build.py](build.py) copies the in-tree [cell source](../RE-009-i3910-static-data/cells.rs),
the included [callback](../RE-009-node115-abci-program-label/probe.rs)
and `src/node115-base/src/build_mode.rs` into a temporary root. The
initializer resolves the current executable, selects the last normal
path component, accepts valid UTF-8 and copies the result. Failed
lookup, missing name and invalid UTF-8 produce an empty string.
Executable-query failure invokes the I/O error destructor.

The earlier four-unit cell build emits a 173-byte destructor with an
out-of-line call on cleanup. Raising the LLVM cold-callsite inlining
threshold to 100 yields the 209-byte destructor and leaves four extra
terminal no-ops in the callback's FDE at four units. Eight codegen units
with that threshold reproduce both 84-byte FDEs without trimming. These
are successful comparison settings. The original cargo graph and
compiler flags remain unknown. [compiler.json](compiler.json) retains
the two unplaced bodies, compiler field records, CIE, FDE, LSDA, cell
and current_exe export. The callback, destructor and cell occur in the
same relocatable object. [variants.json](variants.json) preserves the
two earlier configurations and the alternate conversion control.

## Independent placement

* [anchors.tsv](anchors.tsv) gives seven unique previously linked
  helper matches among complete FDEs. The immutable `from_utf8` build
  witness covers the [shared conversion address](../RE-002-node115-std-float-link/README.md).
  A fresh `current_exe` export agrees with the previous sysroot census.
  Its 200 fixed bytes uniquely select one of 120 same-size FDEs. Those
  five internal fields are outside the callback claim.
* The destructor has 34 fixed matches among 114 FDEs. [Four calls](caller-sites.tsv)
  from three unrelated functions with separately verified Rust objects
  identify the same address. The compiler's local reference selects
  that destructor. Its independently placed result matches the earlier
  [Wave 20 source](../RE-002-node115-wave20-alloc-drop-link/README.md).
* [slots.tsv](slots.tsv) follows unique RELATIVE entries for internal
  GOT addresses, named GLOB_DAT for memcpy and JUMP_SLOT plus the PLT
  stub for _Unwind_Resume. The [field list](fields.tsv) records each
  signed value computed as destination plus addend minus field address.
  Every field starts at zero in the object. The two sized frees from
  the callback resolve to the same slot. No operand is copied from the
  selected code or the prior binding list.
* [Two consumer paths](consumers.tsv) independently identify the shared
  cell at offsets zero, eight and 24. They call the same Rust Once
  implementation, rejoin the ready path and retain their separate
  exception cleanups. The compiler's R_X86_64_64 on the first word
  points to the name function. The node keeps that file word zero,
  stores state 3 at +24 and provides the sole RELATIVE relocation with
  addend `0x15689d0`. Neighboring slots bound its location in .rela.dyn.
  The argument cache at `0x64f01c0` has equal initial bytes but addend
  `0x1568de0`. Substitution fails.
* [placement.py](placement.py) determines header ranks, bounds each
  FDE and LSDA using the immediately adjacent outside owners, and
  resolves the Rust CIE personality. The callback's protected range
  `[+127,+251)` lands at `+301`. The destructor's `[+62,+67)` lands
  at `+138`. [unwind.bin](unwind.bin) contains the callback's search
  pair, whole FDE and 18 semantic LSDA bytes. The two exterior alignment
  bytes are verified separately and excluded from those 110 bytes.

The starting allocation `0x15689d0` is fixed by the earlier registered
window. The linker removes both selected owners from its frame catalogue
and recomputes [all 816 bytes](compared.tsv) after erasing them together
with fills `00` and `cc`. It derives the same placements in each run.
The intact reference comparison then finds one fixed match among 70
331-byte FDEs. [checks.py](checks.py) verifies every byte flip, removes
or redirects dynamic slots, changes compiler addends and consumer
displacements, and restores the earlier `map` plus `unwrap_or_default`
counterexample at offsets 173, 176 and 177.

## Replay

Run from repository root with Python, Capstone and pyelftools. The second
command needs Linux x86-64 and Rust 1.95.0. It uses a single CPU and
automatically removes the temporary compiler products.

```sh
p=research/work-items/RE-009-i3910-program-proof
python3 -B "$p/replay.py"
nice -n 17 python3 -B "$p/build.py"
(cd "$p" && sha256sum -c MANIFEST.sha256 && sha256sum -c inputs.sha256)
```

[build.log](build.log) and [offline.log](offline.log) contain the compiler
and static replay results. `--proposals` on the replay emits a replacement
for the current callback row with its original ID plus three disjoint
node-runtime data candidates. The previous destructor and cell allocations
are retained. This evidence does not establish the executable filename,
runtime mutation or poisoning behavior, all transitive helper links, or
a component identity milestone.
