# RE-009 · #3910 · Shell::wait_inner placement

Linux x86-64 node #115 has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The directory-copy helper at `0x15028f0 + 0x1a5` calls through GOT slot
`0x64e0a20` into the single FDE `[0x1535fd0, 0x153661e)`. This is the
existing Storage row `node115-storage-3910-dec24-1535fd0` in
`research/byte-windows/fp-storage-3910-dec24-shell-files.json`.
Materializing both inline and shard entries at
`3ec973d625a1aced38545d4d46000651ed099323` found this one overlap among
133,113 rows. This packet adds no windows.

## Result

| Comparison | Equal bytes | SHA-256 of candidate |
| --- | ---: | --- |
| Rust object | 1,371 / 1,614 | `8275260ede9d51ee7abb01a44bf680e63b24047003965dfa15ac7af7d8119ca5` |
| Object outside 65 four-byte fields | 1,354 / 1,354 | same object |
| Placed, no masks | 1,614 / 1,614 | `fec49f3080f33e421de1b1741eb045092e73287d6186b12d6e5c60ba42458c73` |

The Rust source and unlinked bytes remain in
[the shell files packet](../RE-009-i3910-storage-dec24-shell-files/).
`bodies.bin` offset 1490 length 1614 is the compiler input to placement.
`placed.bin` offset 0 length 1614 is the output. The first record of
`comparison.json` contains raw difference offsets, the measured result,
all 65 computed operands, 20 witness IDs, code references, candidate
lists, unwind data and controls. Its residual relocation array is empty.
`compiler.json` contains the unlinked object fields, probe templates and
compiler unwind record. Only a trailing numeric `.llvm.` suffix is stripped
from symbol names.

## Reproduction

From the repository root with the #115 ELF installed, run

```sh
q=research/work-items/RE-009-i3910-shell-place
python3 -B "$q/verify.py"
python3 -O -B "$q/verify.py" --rebuild
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

`--rebuild --write` regenerates the two JSON files and placed bytes after
the comparisons succeed. The ordinary replay uses only Python and the
committed probes. The offline build uses rustc 1.95.0 (59807616e), Linux
x86-64, LLVM 22.1.2, opt-level 3, overflow checks, v0 symbols, 256 codegen
units and ThinLTO. It imports the shell packet's build recipe and ELF parser.
Each build uses its own empty Cargo home, the existing vendored anyhow
1.0.86 and shlex 1.3.0, and the harness allocator shim. Unresolved allocator
symbols are allowed in the throwaway link. Neither executable is run.

`offline.log` records the single-CPU Boat 06 runs. That scratch tree used
the imported shell packet and a 34-row extract from the full registry on
Boat 08. The full overlap check on Boat 08 used
`PYTHONPATH=tools python3 -B` and `tools.byte_progress.load_registry(".")`
on the revision above. The verifier applies the overlap check to the
registry in the replay checkout. `disassembly.txt` was collected after
prediction with GNU objdump 2.42, `-dw -Mintel --start-address=0x1535fd0
--stop-address=0x153661e`. It is excluded from the prediction inputs.

## What determines the fields

After authenticating the input, the verifier erases all 1,614 text bytes.
Its witness reader also rejects any access overlapping those bytes. It
uses the raw compiler slice and independently recovered bindings. It does
not load the old destination records or use the shell packet's callee map.
For the 18 PC32 and 12 PLT32 fields, write the signed little-endian
`S + A - P`. For the 35 GOTPCREL fields, substitute the GOT slot for S.
P is the address of the four-byte field. Only after forming the complete
candidate does the verifier reload and authenticate the target for comparison.

* Two registered curl callers combine the same word generator and
  `/tmp/curl.` format with String Display at `0x1531e10`. The command
  output function at `0x1536720` agrees. A restart assertion at
  `0x1534ff0` supplies the 26-byte needle, calls a boolean search and
  tests its result. Its `0x1531e30` callee is the next aligned FDE after
  Display and refers to the compiler's `core/src/str/pattern.rs` location
  at 1811:73. This binds the search by independent call semantics. The
  harness's own out-of-line search helper differs in size.
* The 4-byte mergeable constant `2>&1` has four occurrences. Three belong
  to larger encoded format strings, leaving `0x45a0f0`. The 218 occurrences
  of `-c` reduce to one using the adjacent nonmergeable object sections for
  redirect format, flag and `/bin/sh`. The separate command output function
  confirms both arguments and the Command constructor and argument slots.
* The second probe retains the address of the io::Error destructor in the
  auxiliary `searches` function. This yields by-reference cleanup in the
  error closures while keeping all caller bytes, fields and unwind data
  identical. Each 115-byte closure has 16 masked FDE matches. Its unique
  spawn or wait error literal selects `0x1536620` or `0x15366a0`
  respectively. Both select the same reference formatter `0x1500960`
  and anyhow formatter `0x153dd10`. Earlier FDE twin labels mentioning
  ensure_dirs describe the equivalent template. The observed operands
  distinguish these diagnostics.
* The output caller selects one of two Command destructor copies on
  three independent paths. The second process caller at `0x1565460`
  pairs the other Command copy with one of the two candidate Child
  destructors. The prediction assigns the remaining nearby Child
  destructor to this module. This pairing is an inference tested by the
  final comparison and by substituting each alternative. Both candidates
  close four optional descriptors.
* The independent accessor `0x1560a40` supplies the cached argument cell,
  state at +24, Once vtable and source location. The probe's 32-, 40-
  and 24-byte data definitions match the selected data, including the
  dynamic pointer positions. The two state references use addend +20.
  The initializer address comes from the existing registration and dynamic
  pointer. Its full implementation remains outside this comparison.
* Unique FDE template matches bind tmp_path and ensure_dirs. The temporary
  writer confirms the word and path slots. Disjoint registered, hashed
  FDEs bind the allocator, standard library and panic functions. Dynamic
  GLOB_DAT and PLT entries bind close and _Unwind_Resume respectively.

## Exceptions, falsification and limits

The unwind header selects FDE `0x104e31c`, CIE `0x103d604` and LSDA
`0x178828`. The verifier compares the compiler extent, normalized CIE
and CFA bytes, exact 109-byte LSDA, all 17 sites and type list. It resolves
the personality slot `0x64efa28` to rust_eh_personality at `0x5cad7b0`.
Only the personality and LSDA address fields are normalized in the
corresponding CIE and FDE payloads. The `+0x541` site lands at `+0x577`
as in the [unwind packet](../RE-009-i3910-storage-dec24-unwind/).

The verifier rejects an inline status test (1,616 bytes), ±1-byte shifts,
six non-field flips, a shifted mask, all 65 independent displacement
flips, alternative Child, Command and allocator copies, an embedded
redirect, swapped diagnostics and changed unwind bytes, personality or
stale `+0x5d9` cleanup. The placement result covers this one function on
this build. Other helper bodies, complete linkage, runtime behavior and
the Storage milestone remain separate obligations.
