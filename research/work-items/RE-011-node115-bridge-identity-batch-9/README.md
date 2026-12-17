# RE-011 · #3917 · Bridge request tuple placement

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ef0b040e7639f345863a3e7af4636e955341c68f`. Can the four
[retained ABI objects](../RE-001-i3917-bridge-abi-and-state-serialize/)
be placed using the call contexts in the unlinked code and destinations
from other functions? All addresses below are original ELF VAs.

## Evidence

| Tags | FDE | Object equal | RELA fields | Placed equal |
| --- | --- | ---: | ---: | ---: |
| 1–3 | 0x44e6980..0x44e6ae5 | 313 | 11 | 357 |
| 7 | 0x44e6c40..0x44e6de4 | 360 | 15 | 420 |
| 0 | 0x44e82d0..0x44e84a8 | 413 | 15 | 472 |
| 5 | 0x44e96a0..0x44e9835 | 361 | 11 | 405 |

[Verifier](verify.py) checks six direct calls from the 0x4526230
dispatcher and decodes each .eh_frame range. The retained RELA rows
preserve offsets, kinds, widths and addends but omit symbol names.
The inferred roles follow the compiler object's surrounding instructions.
GOT calls with a subsequent null test allocate. The token slice call
passes the result and buffer in rdi and rsi. Deallocation clears edx,
allocation failure passes alignment 8 and size, and the cleanup panic
follows an unconditional branch. Direct calls advancing iterators drop
elements, while the two stack cleanup paths resume or release the outer
allocation. Tag 7 also passes input +24 to the message conversion.

[Batch 6](../RE-011-node115-bridge-identity-batch-6/) supplies the
disjoint update encoder and its three matched destructor bodies.
[Batch 8](../RE-011-node115-bridge-identity-batch-8/) supplies the
message converter. The checker verifies those five full bodies by hash,
derives unique GOT slots from R_X86_64_RELATIVE addends and cross-checks
the shared targets against update calls. It then applies S + A − P
using the GOT slot for type 9 or direct entry for type 4. No displacement
from a compared function enters placement. All 52 zero fields have
addend −4. [Raw output](records.json) retains both comparisons. Changing
each addend to zero, merging the two token destructors, interchanging
allocation with release and corrupting the first instruction each fail.

At 0x44e69bc and 0x44e69cf the shared parameter encoder reads two u64
lanes at +24 and +32. The adjacent stores clear both upper 192-bit
regions. The bridge integration test checks independent high-bit
parameter and maximum nonce values for all three variants.

## Offline replay

Python 3.12.3, GNU objdump 2.42. The input objects were compiled using
Rust 1.95.0, opt-level 3, checked overflow and ThinLTO. This placement
run used the digest-pinned retained Rust outputs. A fresh offline ABI
build was blocked by the missing ethers-core 2.0.14 cache entry.
With the original dependencies cached, pass `--rebuild` to verify both
original harnesses too. No captured executable ran.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-9
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
objdump -d -Mintel --start-address=0x44e6980 --stop-address=0x44e6ae5 artifacts/node/115/hl-node
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```

All four existing dependency windows move from qualified to raw equal.
The denominator is unchanged. Original link order, exception metadata,
the complete dispatcher and full bridge identity remain open.
