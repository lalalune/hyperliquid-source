# RE-002 #3929 · Seven raw Rust link comparisons

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Seven complete FDEs agree at all 79 positions without any mask. The comparison
uses the normal executable of the [HTTP probe](../RE-002-node115-tokio-http-pairs/).
The entire input graph and LLD link precede the comparison. The local executable
retains its own layout. No node address or recovered operand enters the build.

| Node start | Compiler candidate | Unlinked | Linked |
| --- | --- | ---: | ---: |
| `0x2e853e0` | h2::Error cleanup | 51/52 | 52/52 |
| `0x2e856a0` | Error::source | 3/3 | 3/3 |
| `0x2e8a1a0` | Error::cause | 3/3 | 3/3 |
| `0x2e856d0` | Error::provide | 1/1 | 1/1 |
| `0x161a620` | std::io::Result<()> cleanup | 6/10 | 10/10 |
| `0x2c7bb70` | std::sys::backtrace::__rust_begin_short_backtrace | 5/5 | 5/5 |
| `0x5c73150` | addr2line DwoUnit nested Result cleanup in std | 1/5 | 5/5 |

The registry already has the identical five bytes at 0x2c7bb70 under
`node115-runtime-low-start-callback-2c7bb70`. This packet retains the
independent comparison and registers only the other six ranges. The
existing runtime owner, source and component classification stay intact.

## Independent checks

The [unlinked sections](unlinked.bin) agree at 70/79 positions. Their three
R_X86_64_PLT32 fields refer to other functions emitted in the same object.
Local LLD resolved them without help from the node. The [linked sections](bodies.bin)
agree at 79/79 positions. Flipping each individual byte, including the 12 bytes
in those three fields, rejects raw equality in all 79 cases.

* The 52-byte drop reaches a 209-byte std::io::Error helper. Two adjacent node
  tables at `0x645b3f0` and `0x645b410` give the same 40-byte size, alignment
  eight and shared drop and Display pointers. The error table also points back
  to the Display table. Its Debug, Display, description, source, cause, provide and
  type_id method slots correspond to the independently linked H2 tables. Both
  three-byte methods have identical instructions, but use distinct compiler
  sections, symbols and dispatch slots. No one-byte return is attributed by
  its bytes alone.
* The 10-byte Result wrapper branches to a 206-byte std::io::Error cleanup.
  A 20-byte destructor-unwind guard calls it at +9 in both executables.
* The short backtrace body has no relocation. A six-word closure vtable at
  `0x6440b48` identifies the FnOnce shim and repeated lang_start closure entries.
  Their two 13-byte bodies both call this exact address at +4.
* The 5-byte relative jump from the nested Result cleanup reaches a 168-byte
  helper. The 61-byte and 83-byte OnceCell callers independently identify the
  jump through fields +32 and +54.

All 12 related sections in [records.json](records.json) match outside their
compiler fields. No supporting section receives credit. H2 type_id loads a
different 16-byte value in the two builds. Its machine code and the error
description are supporting evidence only. A neighboring 179-byte Hyper cleanup
also differs in its initial instructions. The check preserves both negatives.
These seven exact FDEs do not establish the original crate graph, full data
layout or whole-library equivalence.

## Replay

Use the [HTTP probe prerequisites](../RE-002-node115-tokio-http-pairs/README.md)
and run at repository root. For new paths, add `--build` with that compiler
environment. The two independent retained links both had SHA-256
`c74e784123bdd4268f2d1cef33dc8613810c9e9df3e5a237d8950446a324e235`.

```sh
packet=research/work-items/RE-002-node115-tokio-http-raw
(cd "$packet" && sha256sum -c MANIFEST.sha256)
for root in work/http-pairs-a work/http-pairs-b; do
    python3 -B "$packet/compare.py" --target-dir "$root" --strict-local
done
```

The [checker](compare.py) pins the probe's selected local layout and verifies
each local symbol, input section, compiler relocation, LLD map entry and
the linked bytes. The retained roots also passed the optional full local
metadata check. [Offline output](offline.log) includes the negative cases.
No captured or compiled executable ran.
