# RE-011 · #3922 · eth_chainId synchronous callback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice C, base 8bd4e3e4e5. How does the registered callback convert the
network setting to a response and release the incoming parameters?

## Evidence

- Change types: non-ui
- Proof of change: The complete previously absent FDE at ELF VA 0x2d01390..0x2d01516 matches the [Rust adapter](harness.rs). [Records](records.json) preserve the object and target hashes, raw differences, call sites and symbol destinations.
- Test results: Python 3.12, pyelftools 0.33 and rustc 1.95.0 on Linux x86-64. Two builds agreed. The source variant reading the adjacent word changes byte +59. Truncation, opcode corruption, a missing edge and substitution of the priority fee encoder all fail.
- Runtime logs: [Offline comparisons, chain selector replay and crate tests](offline.log). Neither executable was run.

```sh
d=research/work-items/RE-011-i3922-chain-id
python3 -B "$d/verify.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-rpc-network-ids/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/evm-rpc/Cargo.toml
```

## Observations and interpretation

The name at 0x6023e2 leads through batch 4's registration to descriptor
0x6450638. Slots +32 and +40 select the same function. The consuming
shim at +24 calls it at 0x2dd5850. The verifier checks this second FDE
as a dispatch witness only.

The callback reads a dword at allocation +0x3f8. Its indirect call at
0x2d013bf uses 0x64e2200, relocated to 0x46f3eb0. It follows the returned
cell and reads +0x388. The [network replay](../RE-011-node115-rpc-network-ids/README.md)
binds the selector to IDs 996 through 999. The parameter release precedes
the response stores. The qword is passed with tags 3 and 1 to 0x22d6660.
The extensions replace the previous map. On lookup unwind the ID and
extensions are also released. The Rust adapter models an Arc prefix,
an owned success and an opaque server. Returning the payload directly
from the inner closure moved its stores before parameter cleanup and
produced a 375-byte candidate.

## Limits

The verifier compiles [spec.rs](spec.rs) with the static-replies RPC types,
then the model and batch 6 driver with batch 4's locked allocator, edition
2021, -O, overflow checks, 16 codegen units and ThinLTO. Only the unlinked
callback enters the registry. 345/390 bytes agree raw and 342/342 outside
12 four-byte PLT32 or GOTPCREL fields, with a bijection over eight targets.
The 44-byte exception table agrees. No referenced literals, jump tables
or relaxed instructions in the compared function. The selector and encoder
are opaque boundaries. Their implementations, full object layouts, linked
identity and the component denominator remain open. No gate change.
