# RE-005 #3912 · The full-buffer edge of the trailingStop writer

Action wire and signing, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 636f5ad4768ce4760ec783a4c3c56e9799c9eb8f. Static ELF VAs.
This packet and `tests/test_action_wire_trailing_stop_capacity_115.py`
test whether one argument accounts for the outstanding instruction,
alignment and frame differences in [the Price build](../RE-005-node115-trailing-stop-frames/).
No node or linked probe execution. The standalone Rust wire test uses
synthetic inputs.

## Observation

The call at 0x36b1558 reaches 0x46d4190..0x46d4bfb, FDE 0xef5cd4.
At +1080 the writer loads capacity and at +1083 compares it with length.
Only equality reaches +2275, where RSI still holds capacity at the call
to 0x43bd910. The [earlier transfer analysis](../RE-005-i3912-pretty-trailing-stop/pct-transfer/)
established why passing length has the same effect. It left open whether
the later reloads, alignment and all subsequent branches would follow
from this choice alone.

The ordinary enum and Price build compares against memory and copies
length into RSI on the cold path. Changing the Rust adapter in the
previous experiment moved the activation test and epilogue. Neither
available Rust build isolates the reserve operand. To separate its
effect from earlier optimization decisions, [forward.py](forward.py)
uses the installed rustc LLVM C API on a clone of the probe's optimized
ThinLTO module. It reads no node data. The experiment changes only
argument 1 (zero based) of a reserve call from a length PHI to the
already loaded capacity. It requires an integer equality branch, a
single predecessor on the true edge, the same vector and three unit
arguments. A defined branch makes the compared integers equal on
that edge. There is no extra load. Two incoming lengths lead to the
quote store (34), three to the closing brace (125). Both sites are
checked independently. LLVM verifies and emits each complete module.

## Results

| Mode | Bytes | Reference positions differing from #115 |
| --- | ---: | ---: |
| Ordinary rustc | 2670 | 18 |
| Re-emission without substitution | 2670 | 18 |
| Opening quote only | 2667 | 0 |
| Closing brace only | 2670 | 41 |
| Both | 2667 | 29 |

Each pair reproduced its full object and linked bodies, caller,
relocations, destinations and frame records. The control reproduces
the archived 2670-byte object. The two-site control has 1179 raw
differences and shifted fields. No shared mask is used for that
control or any unequal extent.

For the opening-only diagnostic the unlinked body has 2432 raw equal
bytes and the linked body 2436. All 2423 bytes outside the 61 emitted
four-byte displacement fields agree, including all local transfers,
the reloads at +1135 and +1140 and the two-byte NOP at +1358. The
24-byte CIE and 80-byte FDE agree after decoding and validating the
CIE distance and initial PC at FDE bytes 4..11. Neither has an LSDA.
All 48 call sites have CFA = RSP + 128. See [comparison.log](comparison.log)
and the [full records](comparison.json).

The 41 PLT32 and 13 PC32 fields have the same kinds. For seven GOT
loads rustc uses GOTPCREL and LLVM's C API emits five GOTPCRELX and
two REX_GOTPCRELX. Default relaxation changed four indirect calls into
direct calls in the initial experiment. The diagnostic links disable
relaxation. Replay checks each actual type, addend, opcode, field and
linked displacement. It rejects any other change between object and
link. The unchanged rustc link is retained separately.

This isolates a sufficient code generation change. It does not establish
the original Rust spelling or optimization history. The ordinary Rust
build remains three bytes longer. This diagnostic receives no window
credit. In these links the struct opener, key writer, px arm, reserve
and struct end still have different extents. Diagnostic locations,
helper internals, placement and whole-ELF identity remain open.

## Reproduce

Use offline rustc and cargo 1.95.0, the Linux x86-64 toolchain's
LLVM 22.1.2 shared library, GCC 16.2.1, Python 3.14, pyelftools 0.33
and Capstone 5.0.7. Use fresh directories. The first command prepares
the locked libraries in a new work/aw.* directory. Supply that directory
as LIBS. The frame packet builds the enum and Price source and runs
the independent wire tests.

```sh
r=research/work-items
bash "$r/RE-005-node115-m-action-wire-a/replay.sh"
bash "$r/RE-005-node115-trailing-stop-frames/link.sh" "$LIBS" work/price-pair
d=$r/RE-005-node115-trailing-stop-capacity
bash "$d/build.sh" "$LIBS" work/price-pair work/price-edges
python3 -B "$d/capture.py" work/price-edges
python3 -B "$d/replay.py" | diff -u "$d/comparison.log" -
python3 -B -m unittest -v tests/test_action_wire_trailing_stop_{capacity,frames}_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) includes compiler and input hashes, paired
comparisons, the synthetic test and corruption controls. The capture
command accepts `--write` to regenerate the full records. Replay needs
only Python, the existing evidence and the pinned target.
