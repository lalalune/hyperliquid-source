# RE-011 #3922 · FIFO flat-map search placement on Linux x86-64 #115

Base 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db. Static ELF SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Only this packet changes. search.rs is an independent Rust probe and boundary test,
verify.py checks the object and target, offline.log retains the code hex, unwind
hex, relocations, xrefs and controls, tests.log retains the crate test lines.
MANIFEST.sha256 authenticates these files and this README.

## Coordinator candidates

Upgrade the existing foundation rows in place. No new interval or gate.

| Registered row | Original raw | After symbol placement | FDE |
|---|---:|---:|---|
| node115-alt-l1map-rows-57f5ee0 | 477/492 | 492/492 | 0xf96f30 |
| node115-foundation-map-wide-57fb730 | 462/477 | 477/477 | 0xf9799c |

The independent object's two text sections reproduce both registered source
hashes (RE-001 alt-l1map-rows and foundation-map-wide records.json). The
prior operands already identify memcmp. The additional proof resolves the
30 unequal bytes from the symbol side, checks the complete shared CIE and
two 76-byte FDEs, and tests the concrete Key type on a split deque.

## Observed

Following the transaction and block bindings of RE-010-node115-rpc-store-fifo,
the direct calls from 0x57e69b0 reach entry 0x4dccbc0 and removal 0x4ddd570.
Both call 0x57f5ee0. From 0x57e6d40 the corresponding pair 0x4dcae10 and
0x4ddf0e0 call 0x57fb730. The log shows the direct edges only. For all eight
bodies, read the indexed FDE itself, check CIE PC encoding, decode the whole
range and check local jump boundaries. This does not prove all paths reachable.

For each search, the five object R_X86_64_GOTPCREL fields name memcmp.
The unique ELF GLOB_DAT for that symbol supplies 0x64dfb50 independently of
the instruction bytes. Compare signed slot + addend - field VA at each field,
including the transaction register load, and compare every other byte literally.
No masking or code rewriting. For unwind, use the header's FDE placement,
shared CIE address and caller-checked text address. Check the backward CIE
distance and PC32 section reference, then all remaining bytes including CFI.
Each in-memory target copy with a displaced slot, 31-byte key width or shifted
FDE PC must fail the corresponding check after original ELF authentication.

## Interpretation and limits

The crate has one lib.rs and only std dependencies. Store::new/default,
insert and the order/values accessors model retention with VecDeque and
BTreeMap. The flat sorted deque searched here belongs to the native map,
separate from the birth-order queue. Using the crate Key with opaque usize
and 47-word payloads gives compatible 40 and 408 byte strides. The identical
code supports lexicographic 32-byte search with logical insertion indices
across wrap. Payload types, native tree conversion, mutation code identity,
destruction, locking, libc implementation and runtime behavior remain open.
The test queries empty deques and all 256 tail bytes across a 3+5 split
against a linear rank over Store keys after eviction and replacement.
Only the independent Rust runs.

## Replay from root

Python 3.11+, pyelftools, Capstone and rustc +1.95.0 on x86_64 Linux.
The verifier invokes rustc directly with edition 2024, -O and overflow checks.

```sh
set -eo pipefail
d=research/work-items/RE-011-node115-part-evm-rpc-06-proof
python3 "$d/verify.py" >work/06-replay.log
cmp "$d/offline.log" work/06-replay.log
cargo +1.95.0 test -j2 --locked --offline --release --manifest-path src/node115-rpc-store-fifo/Cargo.toml --target-dir work/06/build -- --test-threads=1 | grep '^test tests::' | cmp "$d/tests.log" -
rustfmt +1.95.0 --edition 2024 --check "$d/search.rs"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

make doctor passed. On the clean base make verify verified 39 imported files
and pinned source repositories then failed in verify_packets with
"Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs".
No exchange files or shared records changed. Validation here is isolated.
