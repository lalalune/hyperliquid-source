# RE-002 #11387 · Tokio signal initialization through Mio UnixStream

Transport, vendored-crates, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision fa1273706aacc696ebe2d88c8e935f2cf7f048a8. Non-UI,
offline static analysis. Only this packet changes.

## Evidence

The registry labels 0x5cfcec0 Tokio 1.54.1 and 0x475b160 with multiple
older Mio releases. [Pair analysis](../mio-stream-pair/README.md) resolved
the stream variant but left its caller open. A single ThinLTO link now
retains both in the same program with the integrated Tokio 1.53.1 and
Mio 1.2.5 versions. The object PLT32 at +19 names exactly the Mio
definition compared below. The target call at 0x5cfced2 reaches it
directly. These are existing intervals, no new gate or registration.
Please retain this as alternate candidate evidence for
node115-w3-thinlto-vendored-crates-5cfcec0 and node115-vendor-475b160.

| ELF VA, end exclusive | Object equal | Fields | Placed equal | LSDA |
| --- | ---: | ---: | ---: | ---: |
| 0x5cfcec0..0x5cfcf88 | 160/200 | 12 | 200/200 | 44/44 |
| 0x475b160..0x475b20f | 135/175 | 10 | 175/175 | 20/20 |

[Raw offline output](offline.log) includes FDE, section bytes, fields,
destinations, exception data and rejected flips. No masks. The PLT32 and
GOTPCREL/PC32 fields use S+A-P with the specified stub, slot or data VA.
Placements are conditional. A wrong edge to TCP accept fails. The
SIGRTMAX and close imports resolve by GLIBC version. The initializer
constructs the stream pair before calling __libc_current_sigrtmax and
collecting the signal storage. The PSHUFD at +54 reverses the fd words.
The LSDA entry 31 05 82 01 00 protects the collection call at +49,
landing at +130 to close both saved descriptors before resuming.
The error path references the 27-byte message, unix.rs 71:53 and an
8-byte size/alignment Debug vtable. Both the vtable and the +182
field name the same drop function. Both target references lead to
0x5cdd280. The Debug slot writer targets 0x5ca5610.

The boxed collection body is 130 vs 139 bytes and error drop is 141 vs
209. Their placement does not establish identity. Debug, panic helpers,
full path bytes and original link layout remain open. Location length
differs with the source directory. The caller and child alone cannot pin
either release or the signal-hook-registry version.

## Lock and replay

The integrated lock lacks signal-hook-registry. Tokio's cfg_signal_internal
allows signal or Unix process. The experiment enables signal in a temporary
copy of the hl-node manifest, anchors relative paths to the checkout,
and supplies the [table](../README.md) candidate 1.4.2 from crates.io.
Cargo metadata must resolve exactly one extra package with libc and one
Tokio dependency edge. The subsequent locked release build uses ThinLTO.
Rustc links a minimal Unix signal consumer with saved compiler objects.
No node, probe or visor runs. This proves a sufficient feature combination,
leaving the original graph and integrated delivery unresolved.

From the repository root with Python 3.12, the FDE TSV and the tools
in the log, acquire the archive once if needed. SHA-256 checked against
the crates.io sparse index si/gn/signal-hook-registry. The archive keeps
its Apache-2.0/MIT licensing. Tokio and Mio retain their MIT licenses.

```sh
d=research/work-items/RE-002-i11387-crate-version-table/tokio-signal-pair
test -f work/shr11387.crate || curl -fsSL https://static.crates.io/crates/signal-hook-registry/signal-hook-registry-1.4.2.crate -o work/shr11387.crate
python3 -B "$d/replay.py" work/shr11387.crate >work/signal-pair.log
grep -E '^(placed equal|init LSDA|LSDA |object |target )' work/signal-pair.log >work/signal-pair.summary
grep -E '^(placed equal|init LSDA|LSDA |object |target )' "$d/offline.log" | cmp - work/signal-pair.summary
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two clean builds agreed on both byte streams, placed hashes and LSDAs.
Compiler symbol suffixes can vary with temporary directories. Next test
the 139-byte boxed collection against other Tokio codegen partitions.
