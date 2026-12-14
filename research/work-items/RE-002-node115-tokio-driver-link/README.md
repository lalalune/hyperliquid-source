# RE-002 · Tokio runtime driver, timers and TCP

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. Neither the captured binary nor the probes ran.

## Result

The [linked image](linked-code.bin) contains 58 additional complete FDEs.
11,453 of 12,649 compiler bytes matched before placement. All 12,649
bytes match after placement, including every displacement. The 26
upgrades cover 7,167 bytes and retain their earlier unlinked digests.
The 32 previously uncovered intervals add 5,482 bytes. The
[offline log](offline.log) gives exact virtual-address intervals. The
[report](linked-comparison.json) records compiler sections, FDE offsets,
relocations and failed controls.

| Method | Start | Bytes |
| --- | --- | ---: |
| TcpStream poll_read_priv | 0x5cdfa50 | 576 |
| TcpStream poll_write_priv | 0x5cdfc90 | 443 |
| TcpListener poll_accept | 0x5cdfe50 | 570 |
| TcpListener from_std | 0x5ce0090 | 200 |
| Runtime Driver park_timeout | 0x5ce0160 | 137 |
| Runtime Driver new | 0x5ce01f0 | 1,627 |
| I/O Handle add_source | 0x5cef190 | 648 |
| Interval poll_tick | 0x5cefad0 | 792 |
| interval | 0x5cefdf0 | 379 |
| Registration poll_ready | 0x5cf22f0 | 434 |
| Sleep poll | 0x5cf2d30 | 703 |

The [contiguous image](linked-text.bin) at 0x5cdf1b0..0x5ce0b30
contains 31 FDEs including six previously exact methods and 194 bytes
of linker padding. Two byte-aligned OnceLock tails follow the first
69-byte callback without padding. The other functions have 16-byte
section alignment. Joining this image to the earlier
[signal registration](../RE-002-node115-signal-registration-link/)
and [harness](../RE-002-node115-tokio-harness-link/) images reproduces
213,264 consecutive bytes beginning at 0x5caca20. The comparison
also retests three earlier functions outside this range. Earlier
functions, padding, data and the joined image get no additional credit.

## Placement evidence and limits

The [probe](probe/src/main.rs) adds the TCP read and write implementations,
listener operations and interval methods to the earlier full-featured Tokio
build. The lock pins Tokio 1.53.1, mio 1.2.5, socket2 0.6.5 and
signal-hook-registry 1.4.2. The earlier probe supplies the runtime and
Once bodies. The new probe provides the network, interval, registration
and sleep methods. The 19-byte Debug adapter before the unit formatter
comes from the standard library. These are reproducible source witnesses.
Other versions or instantiations can give the same output.

* Only compiler relocation fields and linker relaxation sites are
  skipped when screening candidate extents. Final comparisons use all
  bytes. No measured instruction supplies its own destination.
* The last signal literal leaves a four-byte aligned jump table.
  Compiler relocations target 126 offsets inside a 192-byte Error::kind
  body. All 504 bytes select the table for each of three placements.
  Table starts are 0x94c7a4, 0x94d074 and 0x94d500. The adjacent first
  table fixes the TLS fatal message, unit formatter and panic text.
* The verified Location sequence continues from worker metrics and
  Unix signals through two BTree sites to the TLS and Once records.
  Two independent callback pairs supply all four pointers in the
  40-byte vtables. Six consecutive source positions in poll_evented.rs,
  read_buf.rs and stream.rs follow. The listener assertion matches
  sockref.rs line 88, column 9 from the authenticated socket2 archive.
* The two registration specializations have the same compiler template.
  The placement tests compiler order between poll_ready and the
  immediately following poll operation. Swapping the two destinations
  breaks the listener callers. A copy of the signal Driver destructor
  occurs in each of two separate units. Layout and GOT membership
  distinguish repeated bodies. This tests a placement hypothesis and
  leaves the stripped binary's original generic names uncertain.
* The merged hexadecimal digit literal is the one aligned copy before
  the signal strings. The 0x prefix follows the core non-zero conversion
  error. Two optimized-out Instant imports use the matching pre-LTO
  sysroot symbols, file coordinates and strings. The earlier compiler
  builtins window gives the unique __umodti3 slot. The TLS comparison
  reuses the attested context image and rust-lld relaxation, including
  the displaced layout control.

The [independent check](verify.py) replays 376 single-field shifts
(386 differing bytes), 511 alternative placements (1,469 differing
bytes), and one bit change at each of 12,649 positions. Every control
failed equality. The unplaced TCP and interval sections initially
failed resolution for duplicate Error helpers, TLS, borrowed sysroot
literals and the socket2 path. The linked results cover the measured
functions only. They do not establish all helper bodies, full crate
versions, the complete runtime or whole-ELF identity.

## Offline replay

Use the [signal registration prerequisites](../RE-002-node115-signal-registration-link/README.md#offline-replay)
including the same Rust, Tokio and signal-hook licensing references.
Run in each of the two independent target directories with those
variables retained. The archives stay in the Cargo cache under their
upstream terms. Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33 were used.

```sh
p=research/work-items/RE-002-node115-tokio-driver-link
CARGO_BUILD_JOBS=1 RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --target x86_64-unknown-linux-gnu --manifest-path "$p/probe/Cargo.toml"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate" --signal "$cache/signal-hook-registry-1.4.8.crate" --early "$cache/signal-hook-registry-1.4.2.crate" --current "$d/current.json" --socket "$cache/socket2-0.6.5.crate"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registry reconciliation

The Wave 17 overlap scan rejected the existing 0x5cef5a0..0x5cef6c5
candidate when its own placement reappeared in this report. The
comparison helper for reports without IDs could not recognize the
registered IDs. The scan now requires the existing placement helper's
pinned file, ID, endpoints and compiler body digest. A changed field
remains a conflict. The driver, scheduler and builder retain the previous
candidate and registry ID at each independently catalogued start.
