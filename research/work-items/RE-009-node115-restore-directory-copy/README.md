# RE-009 · Directory copy during exact EVM restore

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static analysis only.

## How does the historical directory reach the runner?

All three calls from 0x44681e0 at 0x4468379, 0x44684dc and 0x4468700
load 1 into r8d. At 0x15028f0 the source directory check precedes
destination parent creation. Its failure uses the `copy_dir_with_options `
prefix. The parent walk falls back to the destination when the path
has no usable UTF-8 parent. The four string slices are `cp`, `-al` for
true or `-R` for false, source and destination. The selected flag length
is two plus the boolean. Only the true branch occurs at these sites.

The [shared renderer](../RE-001-startup-command-render-115/README.md)
at 0x15b0450 calls the collector at 0x1541040. Both the initial and
subsequent item paths use 0x150caf0 to skip Unicode whitespace-only
arguments. Original slices survive the test. The quoter at 0x5c67050
receives the original bytes with NUL disallowed. The wrapper joins
successful entries at 0x150d100 with one ASCII space. A NUL takes the
error path through 0x14cca10 and 0x14cbe80. Following the six pointers at
0x63fa258 to the reference and boxed error methods identifies the concrete
type. Its Debug method writes `Nul`. Its Display method writes
`cannot shell-quote string containing nul byte`.

The caller puts tag 2 at +24 and calls 0x1535fd0. The interpretation
as an absent optional boolean is inferred. At 0x1502f90 the preferred
output uses the configured home, `tmp` and `shell_rs_out/{name}`.
After parent creation fails the argument at 0x150311e points to the
whole preferred String. The fallback prefixes that string with `/tmp/`.
On two failures both errors are dropped and the preferred string is
returned. The runner checks the returned parent again at 0x1536072.
The offline projection injects the generated name and the parent check.

At 0x15360e5 the search for `2>&1` precedes the checks for a leading
opening or trailing closing parenthesis. A hit keeps the original text,
even inside quotes. Otherwise either boundary rejects the text. Tag zero
discards output, tags one and two redirect to the generated file and
append its removal on success. See the two format records at 0x44e478
and 0x466ac0. The runner constructs `/bin/sh` with `-c` and that text,
waits at 0x15362fa, and branches to a failure formatter on nonzero status.
The Rust fixture stops at text generation. It neither runs the shell nor
models process errors, lazy mode initialization or name generation.

## Comparison and gaps

Ten dependency FDEs cover 2,825 bytes, with 2,596 equal before masking.
The 8-unit binary uses the real shlex 1.3.0 and anyhow 1.0.86 libraries.
The shlex version is present at three panic sites in the image. The
host registry prefix and the target vendor prefix differ. The verifier
requires the version, suffix, line and column. It checks linked FUNC
names and sizes against saved Rust objects, then masks only four-byte
PC32, PLT32 or GOTPCREL fields with addend -4. It checks operand
destinations, the outer vtable layouts and selected methods. Flipping
one bit at every byte position must fail the byte or destination check.
[Records](records.json) preserve the target bytes, masks and operands.
[Rebuilt bytes](rebuilt.hex) are concatenated in record order.

The two enclosing adapters differ in extent. The probe includes an
offline statement boundary and the join has a different return sequence.
The downcast at 0x14cba80 also remains excluded. Its referenced 16-byte
type identifier differs even though its instructions qualify under a
relocation mask. Other method bodies, imports, allocator, static data
and whole-program identity remain separate obligations. No first-party
or full storage gate changes follow from this result.

## Evidence

Change types: non-ui

Test results: Four offline Rust tests pass in each of two target directories.
Both builds reproduce the executable digest and the comparison files.

Proof of change: The tests consume the existing restore-copy crate's two
prepared argument lists. They check repeated separators, spaces, a single
quote, Unicode whitespace, NUL in the first and later positions, redirection
order, output retry errors, missing or non-directory sources and a file
blocking destination creation. Filesystem changes stay in a synthetic tree.

Runtime logs: [Offline checks](validation.txt). Run from the repository root
with the locked dependencies cached, Rust 1.95.0, GNU nm and Capstone 5.0.7.

```sh
p=research/work-items/RE-009-node115-restore-directory-copy
TMPDIR=/dev/shm bash "$p/check.sh"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
```
