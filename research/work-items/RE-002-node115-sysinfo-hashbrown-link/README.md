# RE-002 · sysinfo hash tables, string trimming and hashing

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [recompiled functions](linked-code.bin) match 10,839 of 10,839
bytes in 19 entire FDEs. Before linkage 10,529 bytes matched.
Thirteen upgrades retain prior IDs, component labels, lengths and
unlinked section hashes. Six new foundation / rust-core windows add
1,320 bytes. The [comparison](linked-comparison.json) lists seven
previously covered functions separately.

## Independent placement

The [verifier](rebuild.py) reuses the
[sysinfo 0.29.11 build](../RE-002-node115-sysinfo-start-link/README.md)
and checks its archive digest and
[MIT notice](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE).
Its unit 06 includes the fallible constructor and three reserve
specializations from the Rust 1.95.0 sysroot hashbrown 0.16.1.
Unit 08 supplies four trim methods, two BuildHasher specializations
and six prior matches. Section lengths, bytes outside compiler
relocations and neighboring FDEs determine placement.

* Seven copies of the capacity overflow string occur in read-only data.
  A unique 24-byte source coordinate at 0x641cc98 points to raw/mod.rs
  line 37, column 40. For each candidate the verifier links the
  compiler's 25-byte panic sequence with this coordinate and the prior
  panic_fmt slot. Eight call sites in disjoint FDEs beginning in
  0x1430000..0x1460000 select only 0x49bd80. This check follows the
  [Clap reserve proof](../RE-002-node115-clap-hashbrown-reserve-link/README.md).
  Substituting any other copy fails all four sysinfo callers.
* The final system source coordinate fixes the next empty-table
  descriptor. Its relative pointer, complete bytes and zero interior
  relocation count agree. The next group of four string source
  coordinates follows the last vector coordinate. Seven merged
  16-byte constants use independently unique aligned positions.
* Eleven compiler helpers have precisely the same 21-byte section
  and allocator relocation. The first FDE follows the preceding
  system image. Its recorded symbol is a representative of all eleven
  equal candidates. The exact generic type remains unresolved.
* The verifier rejects 99 shifted fields and one first-byte mutation
  in the newly matched sections, 20 more shifted fields in the prior
  matches and 532 alternate placements. No measured target operand
  supplies a linked value. The node and probes were never run.

The [aligned image](linked-text.bin) contains two contiguous runs.
All bytes, including padding, compare without masks. Prior matches
and alignment receive no additional credit.

| Half-open span | FDEs | Padding | Bytes |
| --- | ---: | ---: | ---: |
| 0x5caca20..0x5cc3500 | 150 | 1,196 | 92,896 |
| 0x5cc65b0..0x5cc7520 | 12 | 99 | 3,952 |

The intervening gap and the remaining code, data and whole ELF
remain open.
## Offline reproduction

Run the locked build steps in the
[CPU packet](../RE-002-node115-sysinfo-start-link/README.md#offline-reproduction),
preserving the target directory, archive cache and three registry snapshots.
The [offline log](offline.log) captures two independent target directories
on Rust 1.95.0, with the local probe path replaced by `(probe)`.
The replay also needs the x86_64-unknown-linux-gnu Rust sysroot and
LLD, GNU as and Python 3.14 with pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-sysinfo-hashbrown-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
