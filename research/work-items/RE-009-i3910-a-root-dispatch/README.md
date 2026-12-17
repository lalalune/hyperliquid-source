# RE-009 / Issue #3910 — snapshot root dispatch

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a9c19473ef. Static ELF reads and local Rust builds only.

## Which inputs reach the lower storage worker?

The caller at 0x269a7f4 passes its 74-pointer block and a root to
0x2b7f5b0. [map_root.py](map_root.py) rechecks every capture against
the caller instructions using the prior freeze packet's offsets. It
decodes the launcher's register transfers through 0x2b8076a, checking
both copies of the 59 singleton slices. Slot zero takes the block base.
Slots 1 through 58 take pointers 16 through 73 respectively. Grouping
the first 16 captures under slot zero is inferred from this boundary.
The overflow check at 0x2b7fc0f returns 1 for the signed minimum tag.
Otherwise a count different from 59 at 0x2b7fc1a returns 3.

[records.json](records.json) preserves the 59 table bindings, including
size, alignment and the RELATIVE addends at +0, +24 and +32. There are
45 distinct tables, 44 visitor destinations, 36 constructors and 28
distinct non-null drop destinations. Slots 17 and 24 share both method
destinations while their table addresses differ. Slot 55 uses slot 24's
table. No table is substituted for another. These bindings describe the
target inputs. Concrete visitor bodies and their data remain unverified.

0x2b807df calls 0x29f9300. Its serial path at 0x29f93c9 calls the worker
at 0x26e1660. The worker calls +32 at 0x26e1720 for an absent child,
installs its 24-byte return and calls +24 at 0x26e16fa on the child.
The visit stops on a result other than 4. The Rust names in
`src/node115-db/src/root_dispatch.rs` are inferred. Status 0 and 2 have
unknown meanings. The probe passes groups by value to a Rayon zip and
uses a generic writer with Sink as a compile-time stand-in. This worker
never calls the writer. Both method calls are through the input tables.

## Scope of the comparison

Only [0x26e1660, 0x26e17ea) is registered as a dependency window.
The linked Rust STT_FUNC, its FDE and the node FDE are each 394 bytes.
Every byte agrees without normalization. There are no text relocations
in the worker. [rebuilt.hex](rebuilt.hex) comes from the independently
linked Rust executable. The same build with a plain for loop in place of
the inner try_for_each produced a 378-byte worker and is excluded.

The parent at 0x2b7f5b0 (4668 bytes), its scheduler and its vtables get
no byte credit. The other open lower FDEs from the original disjoint
census are checkpoint discovery at 0x25d3f20 and a blocking task at
0x2b2be60. The census is a lower bound. Storage identity stays open.

## Offline verification

Run from the repository root with rustc 1.95.0 and Python 3.12.
The probe uses vendored Rayon 1.10.0, rayon-core 1.12.1 and
tikv-jemallocator 0.6.0 with edition 2021, ThinLTO, opt-level 3, 16
codegen units, checked overflow and linker --emit-relocs. The rebuild
uses the ELF reader from RE-009-i3910-a-snapshot-vectors. The [log](offline.log)
includes the Rust test summaries, live builds and negative controls.

```sh
p=research/work-items/RE-009-i3910-a-root-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_HOME=$PWD/work/storage-a/empty CARGO_TARGET_DIR=$PWD/work/storage-a/build
for c in src/node115-db "$p"; do
  cargo +1.95.0 test --offline --locked --manifest-path "$c/Cargo.toml" -j4 -- --test-threads=1
done
python3 -B "$p/rebuild.py"
python3 -B -m unittest discover -s tests -p 'test_storage_a_*115.py' -v
python3 tools/byte_window_overlaps.py
```
