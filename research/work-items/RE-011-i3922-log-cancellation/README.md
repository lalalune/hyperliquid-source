# RE-011 · #3922 · eth_getLogs cancellation and Slice C dispatch census

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `eac9b25aff`. What is released before first poll, during a log scan
and when cleanup unwinds?

## Evidence

- Change types: non-ui
- Proof of change: One previously missing 131-byte FDE at 0x29eab90..0x29eac13 matches [logs.rs](logs.rs) under seven object relocations. [Records](records.json) include raw differences, unwind data, input hashes and the dispatch census.
- Runtime logs: [Offline comparisons and crate test summaries](offline.log). No target execution.
- Test results: Python 3.12, Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. Repeated builds agreed. Removing one scan word changes four bytes outside relocations. A changed state, short extent, missing relocation and exchanged destructor are also rejected.

```sh
d=research/work-items/RE-011-i3922-log-cancellation
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Observations

In the request poll at 0x2d06f90 the copy at 0x2d077b1 takes 400 bytes.
The allocation takes 1944. The LEA at 0x2d077f8 selects 0x64458a0,
whose RELATIVE entries pair this destructor and the poll at 0x2a2cb70.
The call at 0x2d07816 uses slot +24.

- State byte +0x790 equal to zero transfers cleanup of the initial argument to 0x29ee290.
- State 3 calls 0x29e8830 on +0x218 then 0x29e4c10 on +0x1a0 and clears +0x791. The latter call still happens if the former unwinds. The cleanup path clears the same flag before resuming the unwind. A second panic reaches the indirect call through 0x64df4c0.
- Other states return directly.

The Rust model infers a filter, a store and a suspended scan. Their
internal fields and the individual helper implementations remain open.
Only the outer cleanup is measured. Edition 2021, -O, overflow checks,
one codegen unit, unlinked object. 105/131 raw equal, 103/103 equal
outside four-byte PLT32 and GOTPCREL fields, five distinct destinations
in bijection, no literal pools, jump tables or relaxations. The 32-byte
LSDA matches verbatim. No complete unwind or linked identity claim.

## Candidate census

The verifier rechecks the batch 4 descriptor slots for 26 methods,
decodes the 15 async request polls in full and follows each unique
RIP-relative handler table to a drop and poll FDE. Handler polls are
cross-references outside Slice C. Of the 15 handler drops, 12 now have
windows. The remaining three are eth_call, eth_estimateGas and
eth_feeHistory. The synchronous eth_getStorageAt callback at 0x2d018b0
and its consuming shim at 0x2dd60f0 are both outstanding.

The union of 52 callback and consuming slots, 15 request polls, 15
handler drops and 22 prior location-reference FDEs contains 89 distinct
Slice C FDEs (88,247 bytes). With this change, 39 (63,688 bytes) are
absent from the evm-rpc shard by exact extent and digest. The verifier
prints the live intersection separately from the stable records. This
is a bounded candidate set including generic shims. The prior closure
packet supplies the location leads. Ownership of shared code and
coverage beyond these anchors remain unresolved. No gate change.
