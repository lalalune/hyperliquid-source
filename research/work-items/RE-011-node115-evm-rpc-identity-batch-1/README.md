# RE-011 · #3922 · Transaction index lookups

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `685618a3599e6bc5697075423c606d9a3f9e34d3`. This batch covers two
of the seven previously unregistered sub-1500-byte FDEs in the closure
packet. The packet has 48 distinct location-referencing FDEs (145,280 B).
The registered intersection grows from 8 to 10, leaving 38 (133,884 B).
Location references do not establish the entire component denominator.

## Evidence

- Change types: non-ui
- Proof of change: The two new outer polls in `src/evm-rpc/src/transaction.rs` share the number/index store poll and handle missing keys before calling it. Both previously absent windows qualify under object relocations only.
- Runtime logs: [Offline comparison](offline.log) and [raw differences, masks, call/data references and hashes](records.json). Neither ELF was executed.
- Test results: On Linux x86-64, two independent rustc 1.95.0 builds reproduced the object bodies. The 18 component tests passed, including ready, missing, acquire error, pending, cancellation, index extremes and inner error paths. Reproduce from the repository root with the commands below.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x2a267a0 --stop-address=0x2a26d3c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2a29760 --stop-address=0x2a29d22 artifacts/node/115/hl-node
```

## Observations

ELF VAs, exclusive ends. Each start is both an unwind record and an
R_X86_64_RELATIVE addend for the indicated poll slot. The preceding two
words give size and alignment. The verifier derives all six source
locations from the relocated path pointers. It records each resolved #115
PC-relative destination in relocation order, including GOT slot addresses.

| VA range | Slot | Layout | Body | Raw equal | Equal outside masks |
| --- | --- | --- | ---: | ---: | ---: |
| 0x2a267a0..0x2a26d3c | 0x64456c0 | 568 / 8 | 1436 | 1314 | 1312 / 1312 |
| 0x2a29760..0x2a29d22 | 0x6445810 | 584 / 8 | 1474 | 1350 | 1350 / 1350 |

Both call 0x2a06530 with the request word then 0x2a06710 with server
+0x3d8 on success. The first (evm_rpc.rs line 337, evm_store.rs lines
277–278) calls 0x2698760 at 0x2a26ad5. The byte at rsp+0xb8 selects a miss
or two words at +0xc0 and +0xc8. The second (lines 347, 296 and 452) calls
0x2698b20 at 0x2a29ad1 with the store's +0x28 index. It takes the height
from rdx and the supplied index from the saved input. On a hit both write
tag 5, height, store pointer, index and handle into the inner frame and
call 0x2a0c920. The miss arms load tag 2. A 16-byte comparison with 4 at
0x4566e0 identifies pending. Both outer poll state bytes (+0x230, +0x240)
distinguish suspension from completion. Calls to 0x29e4c10 follow the
inner operation and occur on unwind paths.

## Interpretation and limits

The inferred methods are eth_getTransactionByHash and
eth_getTransactionByBlockHashAndIndex. The traits separate these paths
from the unresolved store, request context, response and conversion
implementations. Only the two monomorphized outer polls are compared.
The ABI harness reuses the hashed MIT #3922 poll models, replacing their
entrypoint and omitting their unused external allocator. That earlier Cargo
build lacked tikv-jemallocator in the local offline cache. Direct rustc
uses edition 2021, -O, overflow checks, one codegen unit, ThinLTO and
save-temps. The modeled helper bodies and synthetic tests supply no helper
identity credit. An earlier async-fn block wrapper swapped two loads at
offsets 82–87. Explicit capture of the composite key reproduces their order.

`bodies.bin` contains only the newly compiled object sections. Both full
extents qualify after masking 31 four-byte PC32, PLT32 or GOTPCREL fields
each, with no relaxations. Neither is raw-equal. Flipping the first opcode,
truncating the source or deleting the first relocation fails for each.
Jump table contents, indirect callees, final linked data, unwinding behavior,
runtime equivalence and component identity remain open. Next isolate
the shared 0x2a0c920 poll and its nested future.
