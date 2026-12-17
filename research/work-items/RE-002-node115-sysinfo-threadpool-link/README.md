# RE-002 · textwrap and threadpool methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [linked code](linked-code.bin) matches 27,481 bytes in 73 complete
FDEs, up from 25,231 matching bytes in the unlinked sections. Forty-six
upgrades preserve their registry IDs, extents and original body hashes.
Twenty-seven new foundation windows add 3,746 bytes from 23 rust-core,
two rust-std and two rust-alloc instantiations. Eleven previous matches
remain excluded. The [aligned image](linked-text.bin) covers all 382
FDEs from 0x5caca20 through 0x5cda380 exclusive, including 2,959 padding
bytes in 186,720 total bytes. Neither padding nor the prefix counts again.

## Source and placement

The [locked build](probe/Cargo.lock) adds textwrap 0.11.0,
threadpool 1.8.1 and num_cpus 1.17.0 to the verification inputs.
The [replay](rebuild.py) authenticates the crates and compares license
files with their archive copies. The probe only instantiates library
methods. No captured binary or probe ran.

The 84 consecutive FDEs begin after the earlier disk packet. Section
sizes and fixed source spans select candidates. No comparison masks
remain at acceptance. Source coordinates and consecutive descriptors
begin at the next address after the last disk location. All 38
coordinates, 19 pointers in nine descriptors and four relocated
[switch cases](switches.bin) agree. Three candidate Vec::remove
assertion helpers reduce to one after independent linkage against
the unique message and formatted panic callees. The Error debug
adapter has one linked match among 124 candidates.

The [comparison](linked-comparison.json) retains 21 ambiguous source
shapes with 65 possible assignments, including the chosen assignments.
Sixty-three reproduce the respective full target bytes. Each placement
lists the ID, address, offset, size, status, linked hash and result.
Offsets for prior matches refer to the aligned image. All other offsets
refer to linked code. Function pointers in the poison descriptors
distinguish which of the two 76-byte formatter copies each table uses.
The alias list retains identical-code alternatives. This makes no claim
of unique Rust generic types. The new comparisons reject 752 individual
field shifts. The packet also retains 1,729 alternative placement
failures across all 84 methods and four switch-case controls.

## Independent TLS placements

The panic counter uses the earlier disjoint whole-method trial proof.
For the channel cache and thread-ID sentinel, candidate slots come from
the respective compiler TLS sections and ELF PT_TLS. GNU as and Rust
1.95.0 rust-lld reproduce the GOTTPOFF relaxations at the selected and
perturbed offsets. The replay also checks the PT_TLS geometry.

* The array receive method at 0x5cd4e30 selects a single pair by
  comparing complete trial bodies for all 203 aligned 16-byte
  zero-fill slots and 2,810 initialized zero bytes. This yields
  570,430 trials and selects offsets 3,400 and 40. This search
  supplies only the list and zero-capacity methods.
* The list receive method at 0x5cd3990 independently tests all 203 cache
  positions. Its sole match fixes offset 3,400 for a separate
  2,810-trial search of the zero-capacity method at 0x5cd71c0. The
  latter independently yields offset 40. These two methods supply
  only the array method's final placement. No search supplies fields
  for its own credited method. No target operand is copied.
* The 573,443 trials produce three disjoint donor comparisons. The
  optional raw output concatenates binary SHA-256 values in array,
  list, zero-capacity order, ascending context then sentinel offset.
  The report records byte offsets, individual hashes for list,
  SHA-256 of each row of binary hashes for the other two, samples,
  winners and the digest of the full 18,350,176-byte stream. Both
  builds reproduce the entire stream.

Whole-crate identity, untested helpers, data outside these checks and
the whole node remain open.

## Offline reproduction

Keep the target directory, archive cache and three registry snapshots
from the [disk packet](../RE-002-node115-sysinfo-disk-link/README.md#offline-reproduction).
The probe lock started from the earlier sv2 lock with SHA-256
`cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc`.
The resolution used `cargo +1.95.0 metadata --offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"`.
Use the included resolved lock for replay. The [offline log](offline.log)
records two independent builds and replays, replacing the local
build path with `(probe)`.

```sh
p=research/work-items/RE-002-node115-sysinfo-threadpool-link
CARGO_BUILD_JOBS=1 sh "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --trial-output "$d/threads.bin"
sha256sum "$d/threads.bin"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
