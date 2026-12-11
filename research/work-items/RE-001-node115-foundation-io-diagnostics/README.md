# Foundation I/O diagnostics on node #115

Issue #3906, RE-001. Three previously unregistered functions construct I/O
diagnostics for the line writer and the process supervisor. All addresses are
ELF virtual addresses for Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Registry baseline `e922c587fe762442c813514d635efd007f5102aa`.

| Complete function | Diagnostic source location | Independently compiled expression | Bytes equal before linking |
| --- | --- | --- | ---: |
| 0x14c3ac0..0x14c3b27 | base/src/liner.rs 75:29 | Display the name, then the I/O error | 74/103 |
| 0x1565e50..0x1565eb7 | base/src/ren.rs 209:21 | Debug-format the child process, then display the I/O error | 75/103 |
| 0x1565ec0..0x1565f38 | base/src/ren.rs 262:21 | Display the name, debug-format the argument list, then display the I/O error | 86/120 |

The reconstructed functions reproduce all 226 bytes outside 25 four-byte
relocation fields. The full three functions cover 326 bytes, of which 235 agree
raw. The source uses ordinary Rust formatting. Earlier static work identified
the call into 0x1565ec0 on the process-adapter error branch. This comparison
identifies the formatting and cleanup operations in that destination and
distinguishes its two-argument formatting prefix from the child-only diagnostic.
[Caller evidence](../RE-015-build-selection-115/README.md) · [Retained object bytes](bodies.bin)

Each root names the native file and line through its panic location relocation.
Its compiled format literal agrees in full, including separators and argument
placeholders. The other linked operands lead to formatters, io::Error display,
panic_fmt, the destructor, _Unwind_Resume and panic_in_cleanup. The compiled
source location refers to this evidence harness. Both locations and every
original displacement difference are retained. The chosen reference types in
Rust describe the measured data flow and leave the original source-level ABI open.
[Root operands and masks](comparisons.json) · [Reconstruction](diagnostics.rs)

## Formatter and destructor comparisons

A separate Rust ThinLTO build reproduced the 23-byte name formatter at 0x1500960,
the 205-byte argument-list formatter at 0x15343d0, and the nine-byte child
formatter at 0x156d7e0 outside their own relocation fields. The last formatter
uses a GOT slot that leads to 0x5ca73b0. Its Rust counterpart names the
standard library's Debug implementation for Child. The native body references
the four literal labels Child, stdin, stdout and stderr. The complete 301-byte
formatter comparison retains 195 differences outside relocation fields. These
helper comparisons add no first-party or dependency windows.

The two native destructor destinations span 209 bytes each. The root build's
destructor spans 175 bytes. When the harness also exposes io::Error through a
trait-object vtable, the compiler retains its address-taking destructor ABI.
Dropping that use changes the cleanup argument from a stack address to a loaded
value in all three roots. The verifier retains the differing opcodes, offsets
and source digests and rejects those alternate roots. The synthetic vtable
supplies a compiler constraint. Its use in the original crate is unknown.

The FDE, CIE and LSDA addresses delimit the native roots. Unwind-program and LSDA
equivalence, allocator behavior and whole-program linkage remain open. These
three first-party windows increase Foundation's selected comparison from
276 to 279 functions and from 59,414 to 59,740 bytes. Full identity remains open.

## Offline reproduction

From the repository root with Linux x86-64, Python 3, rustc 1.95.0
(59807616e, LLVM 22.1.2) and llvm-readobj 23.1.3, run the following commands
with a fresh output directory. Only the compiler and static analysis tools run.
Both the independently compiled harness and the captured node remain unexecuted.

```sh
p=research/work-items/RE-001-node115-foundation-io-diagnostics
out=work/foundation-io-diagnostics
python3 "$p/compare.py" "$out"
cmp "$p/comparisons.json" "$out/comparisons.json"
cmp "$p/bodies.bin" "$out/bodies.bin"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](replay.txt) · [Compilation and negative controls](compare.py)
