# RE-015 #3909 • Serialize the tree-backed duration fields

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 472f3b3f90021aab1b0a27d915d1081332e17265. Independent MIT Rust
in src/node115-spot-mark-codec, unchanged Cargo.lock, sysroot alloc.

## Evidence

Change types: non-ui

Proof of change: previously only physical ring slots could feed the field
writer. DurationField::append_tree now takes a borrowed BTreeMap and emits
the same framing directly from ordered entries. PriceKey declaration order
now drives Ord. Explicit wire selectors are unchanged. No enum ABI assumed.

ELF VAs in hex. At 0x25d5e91 and 0x25d6194 length at +90 gates pxdg before
the root load at 0x25d61d5. At 0x2e49362 NEG overflow selects the mpcg tree.
Both paths call 0x22096a0. The jump at 0x22097fe leads to 0x2209893 calling
0x238a6a0. Key and value returned at strides 16 and 32 enter 0x2288020 at
0x22098b5 unless the key pointer is null or the alternate writer is selected.
See duration-tree for iterator placement and duration-search for the
complete comparator. At 0x35bf984 variant subtraction precedes unsigned
SETA and the secondary kind comparison. Scalar subtraction at 0x35bfa39
puts usdtUsdcPx first. This implies lexicographic order on valid decoded
keys. Invalid raw tags and malformed tree storage are excluded.

## Reproduce

From root with work/ present, Python 3.12.3, Capstone 5.0.7 detail,
rustc 1.95.0 --edition=2021 -O. Replay builds two rlib/probe pairs
and runs only the independent probes.

```sh
p=research/work-items/RE-015-spot-mark-callers-115
m=src/node115-spot-mark-codec/Cargo.toml
cargo fmt --manifest-path "$m" --check
cargo test --manifest-path "$m" --locked --offline
cargo clippy --manifest-path "$m" --locked --offline --all-targets -- -D warnings
rustfmt --edition 2021 --check "$p/duration-tree-wire/probe.rs"
for d in duration-tree-wire duration-wire duration-ring; do
  python3 -B "$p/$d/replay.py" | cmp - "$p/$d/offline.log" || exit 1
done
(cd "$p/duration-tree-wire" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log includes FDE hashes, selected instructions,
immediate bytes, vector prefixes and full output hashes. The first oracle
read opcodes c6/41 for the names. Vector 4 rejected 41, corrected to the
a4 immediates at 25d61a5 and 2e49337. Ring replay changed only its live
source hash. See tests.log for offline Cargo results.

## Implementation and comparison

Test results: 10 tests passed. Two builds agreed with the static model
across 40 fields including presence bytes (28,729,293 bytes), 40 flips
and 40 truncations rejected. Inputs vary named mode, field, empty through
65536 entries, unsigned numbers across bit 63 and all three tied kinds.
Python sorts target field tuples separately from Rust tree insertion.
The model uses pair-and-scalar immediate stores, duration-ring header
thresholds and duration-wire value framing with absent times. Test tree.rs
also checks present text. No target execution, compiled identity, masks,
helper closure, registry change or gate requested. Next trace removal
from both backings through 3ce7650.
