# RE-002 · Standard-library TCP address methods

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

| Complete FDE | Original equal | Final equal | Fields |
|---|---:|---:|---:|
| 0x5c8b650..0x5c8b79f | 306 | 335 | 9 |
| 0x5c8b7a0..0x5c8b8ef | 306 | 335 | 9 |

Both existing census labels used TcpListener::socket_addr. The
compiler sections are indistinguishable before relocation. The
rustc 1.95.0 x86-64 std archive supplies separate TcpStream socket_addr
and peer_addr sections, with getsockname and getpeername imports
respectively. Its public local_addr and peer_addr wrappers each refer
to the corresponding internal section. Sections 992 and 994 agree
exactly with the original 335-byte rustc bodies. These local-address
aliases do not identify a unique listener or stream type.

External references from Hyper AddrIncoming::from_std and a second
caller identify the local path. Stream::peer_addr and a Hyper TLS
connector identify the peer path. Both predict equivalent assertion
messages, locations and invalid-argument records from 0x5ca9f00,
plus the errno and panic slots. No measured FDE supplies placement
bytes. The first field distinguishes the methods. The existing
RE-002-i3929-sysroot-peer-relocations candidate at 0x5c8b7a0 retained
eight correct fields, 332/335 bytes. Its previously rejected trial
using the local import differs at byte 80. Replay verifies both prior
bodies, the rejected trial and all nine fields independently.

The raw total is 612/670. Existing placements account for 638/670
before this step. After placement both FDEs match fully. One-field
shifts yield 18 differences. Forty alternate substitutions yield 80
differences. All 670 one-bit mutations fail. The archived std object,
its original compilation source, caller bodies, dynamic library bytes
and data references are outside the counted code.

## Offline replay

Run at repository root with rustc +1.95.0 for Linux x86-64, GNU ar,
readelf, objdump, objcopy, Python 3.14, pyelftools
0.33 and Capstone 5.0.7. The two input roots are fresh extractions
of pinned Rust compiler sections. This check does not recompile
the source probes.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-socket-addresses-link
base=1cb55f3d6dc9184766bb40787419ca6ba5c223a8
for rep in a b; do
    old=$(mktemp -d)
    git show "$base:research/byte-windows.json" > "$old/windows.json"
    git archive "$base" \
        research/work-items/RE-002-node115-rust-tls-runtime-census/bodies.bin \
        research/work-items/RE-002-node115-rust-tls-runtime-census/census.json \
        research/work-items/RE-002-i3929-sysroot-peer-relocations/placed.bin \
        research/work-items/RE-002-i3929-sysroot-peer-relocations/comparison.json \
        research/work-items/RE-002-i3929-sysroot-peer-relocations/rejected.bin | tar -x -C "$old"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change type is non-UI. [Comparison](linked-comparison.json)
records all field destinations and control hashes.
[Offline log](offline.log) records both replays, hashes and
negative checks. No node execution or network activity was used.
