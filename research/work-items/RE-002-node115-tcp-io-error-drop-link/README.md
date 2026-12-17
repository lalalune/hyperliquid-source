# RE-002 · TCP I/O error teardown at 0x4ecdcc0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The six ELF RELATIVE entries at 0x649e4d8 associate a 101-byte FDE
with the other five [TCP error methods](../RE-002-node115-tokio-tcp-anyhow-link/).
[Stream poll](../RE-012-node115-tcp-stream-polls/) record 41 produced 95
bytes. The [earlier alternative](../RE-002-node115-tokio-tcp-anyhow-front-link/)
from record 27 reached 99 of 101. Both failed candidates remain available.

The [LZ4 timing probe](../RE-012-node115-lz4-timing/) retains several
monomorphizations of anyhow 1.0.86 object_drop in the driver's optimized
objects. Two sections span 101 bytes. The relocations at 27 and 62
select the one calling the destructor of std::io::Error. The other
calls the destructor of net_utils::tcp::TcpError. The [comparison](linked-comparison.json)
preserves both compiler candidates and their symbol references. This
choice was made after examining the earlier two-byte discrepancy.

At offsets 22 and 57 the selected [compiler section](compiler-code.bin)
uses `lea rdi,[rbx+0x38]`. The previous variant loads a word there
with `mov`. The only compiler-byte differences are the two opcode
bytes at offsets 23 and 58. No instruction was changed to obtain
the addressing form.

The [replay](rebuild.py) derives the same seven relative references as
the earlier failed trial from four disjoint functions outside the
dispatch table. It checks each displacement against the existing
negative report before comparing the [linked bytes](linked-code.bin).
The new compiler section agrees in 74 positions before placement
and all 101 afterward, with no masks. Seven shifted destinations and
101 single-bit changes fail. The FDE also points to an identical
28-byte exception table, counted separately from the code.

This reconstructs one method. It does not determine all type
identities, link settings, global crate versions or unwind behavior.
The probe's locked public dependencies retain their upstream terms.
In particular anyhow 1.0.86 is available under MIT or Apache-2.0.
No captured program or compiled probe ran.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14 and pyelftools 0.33.
Run at the repository root with the locked crates cached.
The [offline log](offline.log) records both runs.

```sh
set -eu
p=research/work-items/RE-002-node115-tcp-io-error-drop-link
h=research/work-items/RE-012-node115-lz4-timing
mkdir -p work
for i in a b; do
  d=$(mktemp -d "$PWD/work/io-drop-$i.XXXXXXXX")
  RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$d" cargo +1.95.0 build \
    --release --locked --offline --bin lz4-timing --manifest-path "$h/Cargo.toml" -j 2
  python3 -B "$p/rebuild.py" --objects "$d/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
