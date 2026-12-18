# RE-009 #3910 • Exchange root capture jobs

Storage, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF addresses. No captured program was executed.

## Which iterator reaches the visitor?

The [compact](../RE-008-abci-hash-slots-115/README.md) and
[expanded](../RE-017-abci-block-root-115/README.md) layouts both
reach 0x54423c0. After the 59-element length check at 0x5442a2d,
the caller constructs 59 one-element slices of trait objects. At
0x54435b7 it passes a callback, the second producer's data and length 59
to 0x57c3b30. The job zips mutable input slots with **owned** groups.

The split failures in 0x5b37320 distinguish two kinds of producers.
The source locations reached at +0x2a3 and +0x2bc select
`slice/mod.rs` 984:40 and `vec.rs` 221:35. In the vendored Rayon 1.10.0
these are IterMutProducer and DrainProducer. The array implementation
in array.rs creates the latter from its array. A borrowed group iterator
instead generated a shared slice producer and the wrong second split.
Moving the array and using try_for_each for each group reproduced the
bridge, including its indirect calls. One early 137-byte build used
CallbackA with the wrong argument order and was rejected.

The first input advances by 24 bytes and the second by 16. For a slot
with the empty discriminant 0x8000000000000001 the bridge calls the
constructor at vtable +0x20, then stores 24 bytes. A populated slot
skips that constructor. Both paths call +0x18 with the slot pointer.
A return other than 4 sets the shared stop byte. Other workers can
already be processing their partitions when this happens.

The [records](records.json) pin all 59 descriptor bindings, including
45 distinct tables, sizes, alignments, nullable destructor, visit and
create destinations. The tables are caller inputs. Concrete visitor
implementations and their data remain outside the generic comparison.
The production module in src/node115-db/checkpoint-hash/dispatch.rs is
generic over the boxed sink. Taking its address in the harness uses a
32-byte type parameter. No code in the registered callback handles the
payload. The boxed writer and its destructor are still open.

## Comparison

| ELF interval start | Bytes | Raw equal | Equal outside linker fields | Disposition |
|---|---:|---:|---:|---|
| 0x57c3b30 | 137 | 127 | 125 / 125 | Vendored Rayon dependency |
| 0x5b37320 | 715 | 686 | 679 / 679 | Callee evidence only |

The linker emits the original relocations. The matched callback contains
three four-byte fields with addend −4. The direct call at +0x22 reaches
0x5bbd780. This accessor and in_worker use the same worker TLS offset
in each build. Slot 0x64e4e70 at +0x38 resolves to global_registry at
0x5bbc210. The direct call at +0x7d reaches the zip bridge at 0x5b37320.
There are no literal or vtable loads in the registered body. The live
check also compares the accessor, global registry, in_worker and panic
helper outside their own relocation fields. Those comparisons give no
additional credit. The TLS offsets and transitive data remain distinct.

The bridge has nine fields. Its two indirect visitor calls through the
vtable use fixed displacements and are checked as ordinary instructions.
Both split failures use the nine-byte message `mid > len`. File names,
lines and columns agree but the full diagnostic paths differ. The
verifier requires the negative path result. The bridge has no window.
The build remaps the local workspace prefix to a dot for reproducibility
and uses 15 codegen units for the harness. No target data enters the
compiler or linker. There is no raw-equal claim or gate change.

## Evidence

Change types: non-ui

Proof of change: The [prior census](../RE-009-i3910-b-root-result/offline.log)
listed 0x57c3b30 as uncovered. The [shard](../../byte-windows/storage-b-root-dispatch.json)
contains only that function. The census remains an upper-address lower
bound. Full ownership, data and vtable identity remain open.

Test results: The Rust tests check preservation of a previously initialized
slot and error short-circuiting on one worker. The Python controls flip every
byte on both sides, change the GOT and callee bindings, swap visitor methods
and reject fabricated agreement of panic paths. See the measured output
below for the exact build and test commands.

Runtime logs: [Offline comparisons, tests and census](offline.log).
Integration base 2d65fbbc2e. Use rustc 1.95.0, gcc-13 and pyelftools 0.33 at the repository root.

```sh
p=research/work-items/RE-009-i3910-b-root-dispatch
export CARGO_HOME=$(mktemp -d "$PWD/work/empty.XXXXXXXX")
bash "$p/rebuild.sh" work/storage-b/rebuilt
bash "$p/rebuild.sh" work/storage-b/rebuilt-2
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-db/checkpoint-hash/Cargo.toml --target-dir work/storage-b/hashtests
python3 -B -m unittest discover -s tests -p test_storage_b_root_dispatch_115.py -v
python3 tools/byte_window_overlaps.py
make fde-index
python3 -B research/work-items/RE-009-i3910-b-hub-owners/census.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
