# RE-011 #3918 · transient in-place rehash through cleanup

Linux x86-64 evm #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c6438f2f6651e0bde5512703fee70b6ec03407ee. MIT. Offline.

## Reproduce

Repository root with work/ and cached sibling inputs. Versions in offline.log.
Only independent Rust executes. Compiler flags are in replay.py.

```sh
p=research/work-items/RE-011-node115-transient-rollback-branches
d=$p/compact-i3918
m=src/node115-transient-rollback-branches/Cargo.toml
for f in rehash-unwind-i3918 bucket-release-i3918 compact-i3918; do
  python3 "$p/$f/replay.py" >work/compact.log
  cmp work/compact.log "$p/$f/offline.log"
done
cargo test --release --offline --locked --manifest-path "$m" -- --test-threads=1
cargo fmt --manifest-path "$m" --check
cargo clippy --locked --offline --manifest-path "$m" --all-targets -- -D warnings
```

## Evidence

offline.log records the whole ELF FDE [0x5be0cb0,0x5be0fd7), text offset
VA minus 4096. The two reserve calls at 0x5be1338 and 0x5be177d share it.
Prior linked dependency bytes at offset 3348 reproduce 807/807 without
masking. No new registration. The two POR constant paths resolve to
16 copies of 0x80 at .rodata VA/file offset 0x454f80. Signed PCMPGTB
against zero converts special tags to FF and occupied to 80. At 0x5be0d7f
the import at 0x64df568 mirrors min(n,16) bytes to max(n,16).
0x5be0db9 hashes the current row. PMOVMSKB/TZCNT pick the first special
lane, advancing by 16,32,48,... and retrying from zero on gap alias.
0x5be0dfe compares home-relative wrapped group numbers by XOR.
0x5be0f00 retags in place. Otherwise 0x5be0e3a branches on the former
destination tag, copying 64 bytes into empty or swapping eight words
and retrying the displaced row at the same index. The landing pad calls
the prior guard on this partially transformed table.

## Implementation and comparison

Previously unwind inputs were supplied after hypothetical moves. compact.rs
now models preparation, probing, movement, growth and the error edge
through actual row headers. Input rows use increasing logical bucket index.
The synthetic hash returns Err to model the LSDA edge. Native Rust panics
in the model callback are outside that contract.

differential.rs independently observes rustc 1.95.0 sysroot HashMap reserve
with 64-byte records and controlled cluster hashes. The first key anchors
the physical bucket addresses before removal. Full capacity equals live
count after deletion so tombstones are retained. Actual survivor addresses,
values, hash order, drops and capacity constrain the result. Expected tags
are reconstructed from survivor positions and hashes, including mirrors.
Two builds each pass six successes and 279 caught hash failures. Five
successful cases relocate the home occupant. Five source mutations fail,
including linear probe advance and a wrong slot-header offset. tests.log
adds short tables, gap aliasing and the slot failure with no destructor.
Sibling logs replay unchanged before refreshing the unwind manifest,
previous rehash.rs 9111f4ee26790367933b9a6bb8747d14a94fb2b518c6b753c77f73bba975b14f.

The new model has no byte claim. No actual target execution, native foldhash
failure, allocation migration or full gate. Next test the reserve decision
on either side of half capacity and the allocation limit.
