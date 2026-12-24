# RE-008 #3926 — Wide key iterator feeding the stake and count gate

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial base 24af617e0f99ec44401bb610cf1fb44d3e45e3a7.
Replayed on 816f5ad1b2a607ae1ff7301bf06f8529d18ad663. Static comparison of a
Rust alloc specialization, with an independent projection model.

## Reproduce from repository root

```sh
p=research/work-items/RE-008-node115-stake-count-gate/collector-wide-iterator
bash "$p/build.sh"
python3 "$p/place.py"
cargo test --locked --offline --manifest-path src/node115-stake-count-gate/Cargo.toml
```

build.log records the standalone std probe, compiler and source hash.
Only its tests and the existing Cargo tests execute. Two ThinLTO builds
yield identical probe objects. The dead-code warning concerns the
address-retention binary. Both enum variants run in tests. trace.log
records versions, raw and placed bytes, input hashes and original ELF
VAs. The build uses the member-map-iterator-2387b20 rotation and inline
limits. These are sufficient settings, with no original flags claim.

## Evidence

Collector 0x22bdfa0..0x22be439 calls 0x238a120 at 0x22be04d and
0x22be243. Each checks RAX and copies 16+4 bytes. The other arm
increments by 96 and exchanges exhausted spans. The iterator decrements
the count at +64 and computes addresses with strides 20 and 72 at
0x238a2e1..0x238a2f8. Nine words are opaque layout representatives.
Tests check both returned references, exhaustion, ring wrap, duplicate
projection and tree splits through 1024 rows. No claim about original
payload types or malformed native memory.

The full FDE 0x238a120..0x238a33a matches 522/538 raw object bytes.
Place the four compiler fields with S-4-P using the disjoint narrow
iterator FDE (see member-iterator-locations). PC32 offsets 511 and 526
use distinct navigate.rs records verified through path relocations.
GOTPCREL offsets 517 and 532 use the same unwrap_failed slot. The
result matches 538/538 without masking. Every individual low-bit
mutation fails. The prior sysroot-imports-link placement matched 530.

## Limits and handoff

Controller candidate for node115-rsc-238a120 is the regenerated
work/wide115/238a120.placed at offset zero. Replace partial placement
only. No extra dependency or first-party denominator and no gate.
The Rust model does not establish complete caller, panic, exception
or ELF identity. Next place all 13 collector fields using the existing
borrowed-address-sets wide body and the verified helper destinations.
