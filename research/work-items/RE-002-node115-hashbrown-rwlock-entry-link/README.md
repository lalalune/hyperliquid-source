# RE-002 · Blocked-writer delay recorder and its map entry

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [original ReadSite probe](../RE-012-i3911-rwlock-delay-entry/)
already matches the 770-byte key hash. Its caller reaches 536 of
536 bytes from 526 after three placements. The first-party
recording function reaches 633 of 633 from 605 after seven more.
These two complete FDEs add 38 matching bytes without masks.
All ten shifted fields, 15 alternate destinations and 1,169
single-bit changes fail. The original version control, native
operand observations and hash result remain unchanged.

The [comparison](linked-comparison.json) places both references
between rebuilt methods using their compiler symbols. The only
other direct caller of the key hash calls it twice, identifying
the 1,731-byte resize specialization and its GOT slot. The bcmp
slot follows from the dynamic import. Of three aligned copies of
the f64 conversion threshold only 0x459090 occurs in isolation.

The registry's exact mutex unlock method has an aligned successor.
All three nearest independent users call both slots. The recorder
calls the successor to lock and the identified unlock routine on
both return paths. The slow lock and unlock compiler members are
1,641 and 840 bytes. The target functions are 1,693 and 885 bytes.
The 1,713-byte compiler resize member also differs. No credit
is added for any of those helpers. The complete dependency graph
and ELF remain open.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-rwlock-entry-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
p=research/work-items/RE-012-i3911-rwlock-delay-entry
cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --release --offline --locked -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/release/deps"
```
