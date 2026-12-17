# RE-002 · sysinfo Linux utilities, network records and sorting

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

All 13,904 [linked bytes](linked-code.bin) match in 31 complete
FDEs. Before linkage 12,867 bytes matched. Twenty-two upgrades
retain their previous IDs, lengths and unlinked section hashes.
Nine new foundation windows add 860 bytes, two in rust-std and
seven in rust-core. Eight prior matches are excluded.

The [aligned text](linked-text.bin) extends the jobs image from
0x5caca20 through 0x5ccfd60 exclusive. It reproduces all 144,192
bytes, covering 272 FDEs and 2,166 bytes of included padding.
Alignment and the previous matches receive no extra credit.

## Source and placement

The [replay](rebuild.py) uses units 12 and 13 of the
[sysinfo 0.29.11 bridge build](../RE-002-node115-sysinfo-bridge-link/README.md).
The earlier [system packet](../RE-002-node115-sysinfo-system-link/README.md)
already covered four of these bodies. All four raw sections agree
with those recorded hashes. For the 60-byte RandomState wrapper,
the verifier reuses the earlier complete linked section. The other
38 functions are recompiled and linked here.

* A 24-byte writable static at 0x64fedc0 has one relative pointer
  to the independently matched system initializer at 0x5cbae40.
  Both FileCounter methods use this REMAINING_FILES placement.
  A separate constant at 0x64c4ce0 refers to the 28-byte write
  failure message with the compiler tag and length.
* The aligned end of the worker literal run locates four
  [read_until switch entries](switches.bin). The end of this
  table starts 17 adjacent literals, followed by five error name
  lengths and five relative pointers. All nine shifted pointers
  fail. The merged 4-byte word Zero uses the earlier constant
  pool boundary. There is one aligned rx_bytes and two aligned
  tx_bytes copies. One tx_bytes is internal to a longer unique
  identifier. Using that suffix instead of the separate 8-byte
  constant fails both network methods.
* A complete named calloc section from the
  [jemalloc packet](../RE-002-node115-jemalloc-source-link/README.md)
  has one GOT slot. Crossbeam storage and the other allocator
  helpers use their earlier independent proofs.
* The [comparison](linked-comparison.json) records 330 rejected
  field shifts in the new matches and 400 failed placement
  alternatives. Every FDE and all aligned bytes compare without
  masks. No measured operand supplies a field. The probes and
  node were never run.

Exact generic type identities, other functions, data and whole-ELF
identity remain open. The upstream sysinfo
[MIT notice](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE)
and the other licenses remain in the prerequisite packets.

## Offline reproduction

Run the [job packet build](../RE-002-node115-sysinfo-jobs-link/README.md#offline-reproduction)
and retain its target directory, archive cache and three registry
snapshots. The [offline log](offline.log) records the two independent
bridge builds and replays, with the local probe path replaced by
`(probe)`. Replay uses Rust 1.95.0 and its Linux x86-64 sysroot,
GNU as, Python 3.14 and pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-sysinfo-walk-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
