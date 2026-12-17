# RE-011 · #3922 · Core RPC registration and async callbacks

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `951fea11876693ef379c4535f0779171ddd2a302`. Which of the 26 builder
entries create request futures, and how are those futures bound to the polls?

## Evidence

- Change types: non-ui
- Proof of change: [registration.rs](../../../src/evm-rpc/src/registration.rs) reconstructs the builder, insertion order, ignored errors and per-call server cloning. [records.json](records.json) links the 26 method literals to registrations and callback tables and all 15 async entries to poll FDEs. The prior [permit analysis](../RE-011-evm-permit-routing-115/methods.tsv) traced two routes.
- Runtime logs: [Offline comparisons, corruption controls and crate tests](offline.log). Neither executable is run.
- Test results: Repeated builds with rustc 1.95.0 reproduced the object bodies. The component suite passed 36 tests, including early, middle and final insertion failures and independent future lifetimes. Run from the repository root with Python 3.12, pyelftools 0.33, GNU objdump 2.42 and the locked allocator dependencies cached.

```sh
p=research/work-items/RE-011-node115-evm-rpc-identity-batch-4
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
objdump -d -Mintel --start-address=0x2a05f60 --stop-address=0x2a06528 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d024e0 --stop-address=0x2d03c50 artifacts/node/115/hl-node
```

## #115 observations

All addresses are ELF VAs. The builder at 0x2a05f60 calls 0x2d0ea50
then issues 26 direct calls with distinct name pointers and lengths. It
compares each returned dword to 3. Other tags have a conditional release
through 0x64df4a0, then execution continues. The final copy is 24 bytes.
On unwind it calls 0x29e9c10.

Each registration increments the reference through the first word and
requests 24 bytes. Two ones and the shared pointer initialize this object.
The table at +8 receives a name and a descriptor through 0x64e2198.
The store at registration +0x74 writes tag 0 for 11 methods and tag 1
for 15. The verifier follows the rebuilt object's relocations for each
name, call and vtable independently, checking the target RELATIVE addends.
The descriptor slots at +32 and +40 agree. The consuming slot at +24
also releases the closure reference. Only +40 is established on the
lookup path at 0x2e3913b.

For tag 1, the callback copies 24 bytes from rdx and 24 from rsi into
the first two frame fields. The incremented pointer, r9 and r8 follow
at +48, +56 and +64. The state byte at size minus eight starts at zero.
Only eth_call and eth_estimateGas allocate 136 bytes. The other 13 use
144. Both callback forms reference the same future table and use its
destructor on allocation unwind. The poll at +24 is checked against the
closure inventory. For example eth_getSystemTxsByBlockNumber goes through
0x2d02940, 0x6450848, 0x2d036d0 and 0x6450b08 to 0x2d05000.

## Comparison and limits

The packet builds its support library offline and compiles the crate
modules with edition 2021, -O, overflow checks, one codegen unit,
ThinLTO and save-temps. Only Rust object bodies enter bodies.bin.
The 519 masks cover four bytes each at PC32, PLT32 and GOTPCREL
relocations. No instruction relaxations. Each comparison rejects a changed
opcode, missing first relocation and short extent.

| Allocation | New FDEs | Bytes | Raw equal bytes | Equal outside masks |
| --- | ---: | ---: | ---: | ---: |
| evm-rpc builder | 1 | 1480 | 1179 | 1152/1152 |
| Vendored registration | 26 | 5746 | 5020 | 5018/5018 |
| Vendored async factory | 15 | 2565 | 2161 | 2145/2145 |
| Rust FnOnce shims | 15 | 3510 | 2943 | 2910/2910 |

Before this packet none of the 57 FDEs was registered. Zero raw-equal,
57 relocation-qualified, zero unmatched. The generic wrappers are
conservatively allocated to dependencies given the shared RPC machinery
and embedded z_vendor/jsonrpsee-core/src/server/rpc_module.rs path.
The exact upstream revision is unknown. This adds one first-party
window to the prior 24 (14,404 bytes), giving 15,884 bytes. All 57 are
outside the 48 location-referencing FDEs. Their registered intersection
remains 12. No gate change.

Arc, request ID, parameters, extensions, connection and limit roles are
interpretations. The harness models layout and unwind behavior. It does
not implement insertion, sync handlers, the nested futures or their
destructors. No linked address, exception metadata, dependency version,
runtime or whole-component identity claim. Next compare the cancellation
paths through the shared future drop slots and the polls themselves.
