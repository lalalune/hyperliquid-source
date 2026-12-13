# RE-002 · sysinfo disk, network and map methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked sections](linked-code.bin) reproduce all 10,663 bytes
in 20 complete FDEs. Before linkage 9,905 bytes matched. Sixteen
upgrades preserve earlier IDs, extents and raw section hashes.
Four new foundation windows add 1,040 bytes in three rust-core
helpers and one rust-std method. Six previous matches are excluded.

The [aligned image](linked-text.bin) extends the previous run from
0x5caca20 through 0x5cd2c60 exclusive. All 156,224 bytes compare
in full, including 298 FDEs and 2,339 padding bytes. Alignment
and previous matches receive no additional credit.

## Independent placement

The [replay](rebuild.py) uses units 14 and 15 of the
[sysinfo 0.29.11 bridge build](../RE-002-node115-sysinfo-bridge-link/README.md).
The upstream [MIT notice](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE)
and archive proof remain in the prerequisite packets.

* The 27-byte canonicalize and readlink function adapters have
  two candidates. The unique 216-byte stat helper starts at the
  next alignment boundary after canonicalize. The earlier readlink
  proof excludes the second address. Exchanging them fails both
  disk callers.
* Five growth, trim and hashing helpers use unique positions in
  the earlier string group. A 16-byte hash-map mask has three
  aligned candidates, only one in the early constant pool.
* The 126 [error-kind switch entries](switches.bin) begin directly
  after the preceding error-name table. The only ordinary disk
  literals referenced by these methods are /proc/mounts and /dev/.
  Both immediately follow the switch. Two separately merged
  constants hold the disk-by-ID directory and queue path suffix.
  Four disk.rs coordinates follow the earlier slice indexing pair.
* The [comparison](linked-comparison.json) records 236 shifted
  fields in the new matches, 31 other failed placement alternatives
  and 126 rejected case shifts. Every final comparison includes
  every byte. No measured operand supplies a linked field. Neither
  probe nor node was executed.

These results cover the specified FDEs. Generic type ownership,
whole-crate identity and remaining code and data stay open.

## Offline reproduction

Complete the [utility packet build](../RE-002-node115-sysinfo-walk-link/README.md#offline-reproduction)
first and retain its target directory, archive cache and registry
snapshots. The [offline log](offline.log) records two independent
bridge builds and replays with the local probe path replaced by
`(probe)`. Replay uses Rust 1.95.0, its Linux x86-64 sysroot, GNU
as, Python 3.14 and pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-sysinfo-disk-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
