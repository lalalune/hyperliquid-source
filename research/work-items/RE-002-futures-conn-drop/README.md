# RE-002 #11387 #3929 · Which channel does the client construct at 0x2b44b77?

Foundation allocation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b3d925313c. Static analysis only. No probe or capture executed.

## Evidence

In the ELF VA range 0x2b43290..0x2b47456, be01000000 sets esi to one
at 0x2b44b72. The next instruction e8745be4ff calls the complete FDE
0x298a6f0..0x298a920. The Wave 6 Hyper 0.14.29 client instantiates
futures-channel 0.3.31 mpsc::channel with Infallible, consistent with
the connection lifetime sender at proto/h2/client.rs:135. The direct
cleanup symbol identifies the payload in this build. A different
uninhabited type may have the same layout.

The size check branches to a panic using 31 bytes at 0x601997 and
a Location at 0x6443708. The message, mpsc/mod.rs suffix and 352:5
agree with the object. The build and node path prefixes differ.
The 0.3.34 source moves this assertion to 388. This narrows the
release, without uniquely identifying the entire dependency graph.

| Full compiler section | Bytes | Raw equal | Equal outside RELA |
| --- | ---: | ---: | ---: |
| Original Wave 6 binary, reproduced | 560 | 448 | 448/488 |
| Split library, four units | 560 | 425 | 425/488 |
| Split library, sixteen units | 560 | 489 | 488/488 |
| Arc drop 0x15c2db0 | 275 | 243 | 243/243 |
| ArcInner cleanup 0x29e26c0 | 212 | 188 | 188/188 |
| Shared drop 0x2e8a590 | 107 | 95 | 95/95 |

The split moves the same consumer behind an rlib boundary with the
allocator in the driver. The first build emits PLT32 calls at +465
and +483. The qualifying build emits GOTPCREL fields at +466 and
+485, both through 0x64dfd98. The four-unit build moves the second
field to +481. All 18 masks are four-byte PC32, GOTPCREL or PLT32
fields from the object. The two cleanup paths share the same emitted
child at field +72. records.json retains their full bindings,
CFI (trailing zero padding ignored), LSDA, offsets and hashes.
channel.bin and control.bin contain complete unlinked STT_FUNC bodies.
helpers.bin follows the helper order in the table. Each omitted field,
one-bit mutation in each fixed byte and shifted target rejects.
Only the constructor replaces a prior candidate. No helper credit.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), Python 3.12,
pyelftools 0.33 and capstone 5.0.7. Use the locked public crates.
build.sh records the exact flags including optimization 3, overflow
checks, ThinLTO and a sixteen-unit driver. Both clean builds must agree.

```sh
p=research/work-items/RE-002-futures-conn-drop
h=research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_h2_hyper_tokio_exact
cargo +1.95.0 fetch --manifest-path "$h/Cargo.toml" --locked --target x86_64-unknown-linux-gnu
bash "$p/build.sh"
python3 "$p/channel.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No target placement, caller equivalence, full allocator or panic runtime
closure, system library lock or gate change. Next distinguish the
caller using the Hyper 0.14.16 Never and 0.14.29 Infallible clients.
