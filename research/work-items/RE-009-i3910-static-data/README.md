# RE-009 #3910 · The remaining seven static objects used by Storage

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis and independently compiled Rust only.

A forward scan from the 143 Storage functions found five distinct
addresses in two writable cells, a format template and four pointer
arrays without data registrations. The [replay](check.py) checks all
598 file-backed bytes and 68 dynamic slots, including each slot's
position, relocation kind and addend. The three mixed or literal objects
contribute 70 registered bytes, 54 outside relocations. The all-pointer
arrays contribute zero registered bytes.

| Address | Bytes | Observation and inference | Owner |
| --- | ---: | --- | --- |
| `0x64f0190` | 32 | `0x38c451d` reads state at +24 and `0x38c4f6e` references the base. The executable-name initializer at `0x15689d0` matches 331/331 bytes after placing the ten compiler operands. | Node runtime |
| `0x64f01c0` | 32 | `0x4d98e09` reads state at +24 and `0x4d98ee8` references the base. The initializer at `0x1568de0` calls `args_os` and `Args::next`. | Foundation |
| `0x7cb39e` | 6 | Both `0x38dcd73` and `0x38dce6d` address Rust's compiled `{:#x}` template. | Storage |

The two Rust `LazyLock<String>` values have identical initial bytes.
The state at +24 is 3. Their initializers are distinguished by separate
`R_X86_64_RELATIVE` records at +0. [This particular build](objects.json)
produces a 2,448-byte argument callback versus 2,364 in #115. It supplies
the static object layout and callback role only. It gives no credit for
that callback's code or for any mutable state after initialization.
The [earlier template build](../RE-009-node115-agy-storage-data-wave4/verify.py)
deliberately omitted this six-byte range to avoid an overlap in an older
registry. Its stored compiler bytes still agree and the live registry
was disjoint before this addition.

The [routing evidence](../RE-009-i3910-storage-routing-data/windows.json)
supplies the three names at `0x6408c50` and the two independent 29-key
pools at `0x6479df0` and `0x64b1038`. Each destination is read back. For
the five `Bytes` entries at `0x648c7d0`, the [method records](../RE-009-i3910-contract-encoder/census.json)
also reproduce each target, including the reference back to the same table.
These arrays remain comparison-only because every stored byte is relocated.

## Replay

From the repository root with Python 3, pyelftools and the pinned artifact,
run the first command. The second command rebuilds the Rust inputs on Linux
x86-64 with Rust 1.95.0. The [compiler log](build.log) records a clean
ThinLTO export on Boat. [Two exports](repeat.log) were then checked
against the same projection. [The replay](verify.log) rejects one byte
mutation at every position and both redirection and removal of every slot.

```sh
p=research/work-items/RE-009-i3910-static-data
python3 -B "$p/check.py"
bash "$p/build.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No captured executable was run. This evidence covers seven data objects
and does not establish an identity milestone by itself.
