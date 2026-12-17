# RE-002. AsyncWrite dispatch in Hyper and hyper-tls

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Nine complete .text FDEs match 45/45 unmodified [compiler bytes](bodies.bin).
These small functions have independent evidence in seven sets of
paired dispatch tables. Hyper and Tokio have many identical short
functions. The dispatch context distinguishes these particular roles.

| Receiver family | Slot | Method | Unique FDEs | Bytes each |
| --- | ---: | --- | ---: | ---: |
| Hyper H2Upgraded | 32 | poll_flush | 3 | 5 |
| Hyper H2Upgraded | 56 | Tokio AsyncWrite default is_write_vectored | 3 | 3 |
| hyper-tls MaybeHttpsStream | 56 | is_write_vectored | 3 | 7 |

## Evidence

The [Wave 20 A](../RE-001-node115-wave20-unattributed-a-census/)
hl_w17_conc probe uses Hyper 0.14.29 and Tokio 1.53.1. The
[standalone probe](rows.rs) references Tokio 1.44.2 and hyper-tls
0.5.0 from thinlto_sv1. All credited methods are STT_FUNC symbols
covering their complete executable section with no relocations. The
[replay](rebuild.py) retains the full object pins for both hl_w17_conc
builds. It omits crate and LLVM symbol suffixes in reporting method roles.
No instruction bytes are changed. The hyper-tls archive has varying
metadata. Its object members are checked together in archive order.

The H2Upgraded table pairs start at 0x6400950, 0x640f630, 0x64522b8
and 0x6452350. The last two share both measured methods. The TLS pairs
start at 0x64008b8, 0x640f598 and 0x64523e8. Each second table starts
64 bytes after the first and includes poll_read. It repeats all five
write entries, then points back to the first table. Both descriptors
share the same receiver size, alignment and drop entry.

In all seven cases the drop and poll_write_vectored methods match
complete compiler sections outside their relocation fields. The three
TLS poll_read, poll_write and poll_flush sets also match outside those
fields. These are context only. Several neighboring H2 methods differ
in length. TLS poll_shutdown has 98 native bytes against 79 compiled.
The [records](records.json) retain these mismatches. Exact package
versions and all unresolved helper fields remain open.

The five-byte poll_flush bytes also occur at 0x2e4beb0 in a descriptor
with a 96-byte receiver. Its layout differs from both the 80-byte
H2Upgraded and the 32-byte TcpStream probe. That row stays excluded
alongside 186 other aliases of the three-byte method. The replay
rejects 360 single-bit changes and 18 extent mutations. No node
or probe executable was run.

## Offline replay

Use Python 3.14, pyelftools 0.33, GNU ar and Rust 1.95.0 on Linux
x86-64. The [offline log](offline.log) covers both hl_w17_conc
profiles. For the second run use fresh directories and add
`--target x86_64-unknown-linux-gnu` to the second Cargo command.

```sh
set -eu
d=research/work-items/RE-002-node115-hashbrown-async-write-raw
(cd "$d" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/async-write-raw.XXXXXXXX")
CARGO_TARGET_DIR="$build/sv1" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
CARGO_TARGET_DIR="$build/w17" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/hl_w17_conc/Cargo.toml" --release --locked --offline
python3 -B "$d/rebuild.py" "$build/sv1" "$build/w17" "$build/probe"
```
