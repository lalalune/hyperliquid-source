# RE-001 | Which file reads trim the input?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local changes.
This work covers Foundation [file reads](../../../src/node115-base/src/file_read.rs)
and the [restart setting](../../../src/node115-base/src/restart.rs).
The Rust code is MIT. Dependencies retain their upstream terms.

## Calls and results

The [periodic caller](../RE-008-startup-check-flag-115/README.md) at
`0x2c7da78` passes a copied path to `0x1563bc0`. It forces the argument
cache, then calls the [line counter](../RE-001-startup-line-count-115/README.md)
at `0x1500e50` with `base/src/u.rs:388:11`. An exact trailing `.lz4`
forces the same cache. Both arms assemble the three fields wc, -l and the
path. The recovered parser skips Unicode whitespace, takes the first
nonempty field, rejects empty output with a path-specific error and parses
an unsigned count. The carry tests at `0x15011bd` and `0x15011cf` cover
multiplication and addition on the long path.

At `0x1563bf6` the result tag decides whether to proceed.
An error is dropped. Success, including zero, formats the path with the
ten-byte suffix `.tolerance` at `0x4388e5`. The plain read at `0x1563c4d`
has location `base/src/u.rs:391:29`. It selects `0x1502320`, which reads
UTF-8, calls the [Unicode trim routine](../RE-001-node115-foundation-build-mode/README.md)
at `0x150235f` and copies the result. The caller trims again at `0x1563c79`
and discards the result. No numeric interpretation of that text is implied.
The runner is supplied by the caller. Tests never execute a shell.

The document route at `0x1501b80` expands the home prefix and checks the file.
Absence formats a bounded missing-file diagnostic. The last path component
is scanned backwards for a nonleading dot. The three-byte comparison at
`0x1501cbc` reaches `0x159fca0`. Its scalar tail compares equal lengths,
folding only ASCII A through Z. An rmp extension in any ASCII case selects
the raw byte read. Other names use UTF-8. These buffers retain surrounding
whitespace. A separate read at `0x15b8b74` supplies the entire byte buffer
to a file digest and uses a different error label.

## Evidence and limits

| Target FDE | Rust callback or dependency | Equal raw bytes |
| --- | --- | ---: |
| 0x15022a0 | Plain byte read error | 90 / 115 |
| 0x1502420 | Trimmed text read error | 90 / 115 |
| 0x15040b0 | Document text read error | 89 / 115 |
| 0x1504130 | Document byte read error | 89 / 115 |
| 0x14ccb10 | anyhow 1.0.86 integer parse error conversion | 33 / 41 |

The [verifier](verify.py) follows compiler relocations from the actual Rust
parents. It checks complete function extents, each format template, the
borrowed or owned path formatter, the I/O formatter, cleanup and unwind
edges. Six distinct reader FDEs call both document error handlers. The
[records](records.json) retain the masks and destination bindings for
[unlinked compiler bytes](rebuilt.hex). Only the 34 four-byte relocation
fields are excluded from equality. Mutations cover every displacement,
each entry opcode and 45 context sites. The four error handlers add 460
first-party bytes. The conversion adds 41 dependency bytes.

At 16 codegen units the plain handler bodies differed at offsets 70 and
92. At one unit both pass the error by address on both cleanup paths,
matching the target. The plain reader measured 259 versus 252 bytes with
16 units and its function-pointer shim inlines trimming at one unit.
The integer error constructor measures 157 versus 155 bytes. Full readers,
decoder internals, command execution, nested helpers and linked identity
remain open. The [restart packet](../RE-001-node115-foundation-restart/README.md)
records the integrated reader and the unchanged threshold wrapper.

## Offline replay

[Validation log](validation.txt) includes two offline builds and synthetic
tests of whitespace, raw bytes, invalid UTF-8, extension boundaries,
diagnostic truncation, count overflow, missing paths and symlinks.
No captured executable or private configuration was used.

```sh
p=research/work-items/RE-001-node115-foundation-file-read
for rep in a b; do
    w=work/file-read-$rep
    CARGO_TARGET_DIR="$PWD/$w/deps" cargo +1.95.0 build --offline --locked --release -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-map-helpers/Cargo.toml
    bash "$p/build.sh" "$w/build" "$w/deps/release/deps"
    python3 -B "$p/verify.py" "$w/build"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```
