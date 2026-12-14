# RE-002 · ReadSite resize path

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The third edge of the 536-byte [ReadSite entry](../RE-002-node115-hashbrown-rwlock-entry-link/)
reaches the FDE at 0x47642d0 via 0x64eb138. It was unregistered
in the pinned baseline. The [IP admission probe](../RE-012-node115-ip-admission/)
emits one 1,731-byte sysroot RawTable reserve_rehash section
matching that FDE outside its 17 compiler relocations. No other
FDE satisfies the same comparison.

The [compiler body](compiler-code.bin) agrees in 1,665 positions.
Thirteen direct placements bring the count to 1,717. The
[comparison](linked-comparison.json) binds the other four fields
from disjoint callers. Both 81- and 182-byte cleanup templates
occur in 12 places each. The two [TCP resize methods](../RE-002-node115-hashbrown-tcp-keys-link/)
share one address for each. The ReadSite entry calls 0x477e2b0
before the resize slot, establishing the 770-byte key hash for
both growth loops. This substitution is explicit. The IP
probe's own 391-byte hash has no matching FDE. Its inclusion in
the build gives no evidence of the target's key type. The original
1,713-byte growth mismatch recorded by the ReadSite analysis stands.

The final comparison is exact at all 1,731 bytes with zero masks.
All 17 operand shifts, 28 alternate destinations and 1,731 bit
mutations fail. Only this resize function is counted. Compiler
options, helper identities and other sections across the entire
node remain open.

## Offline replay

Use Linux x86-64 with Rust 1.95.0, Python 3.14, Capstone 5.0.7
and pyelftools 0.33. Repeat with two independent build directories.
The [offline log](offline.log) records both comparisons. Neither
binary is executed.

```sh
set -e
packet=research/work-items/RE-002-node115-hashbrown-rwlock-growth-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/transport-table.XXXXXXXX")
git show d27d6fa9fd02259048b56994b9d67cc6263ff55c:research/byte-windows.json > "$tmp/registry.json"
export RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR="$tmp/build"
P=research/work-items/RE-012-node115-ip-admission
cargo +1.95.0 rustc --manifest-path "$P/Cargo.toml" --offline --locked --release --bin ip-admission -j 2 -- \
  --remap-path-prefix=src/../../../../src/net-utils=net_utils
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp/build/release/deps"
```
