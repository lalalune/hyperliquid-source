# RE-011 #3922: the eth_getCode read under the profiled lock (0x2a4c480)

- Component: evm-rpc. Issue: #3922.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The complete function 0x2a4c480..0x2a4d0da (3,162 bytes) equals the function that rustc 1.95.0 emits for the independently written harness: 2,872 bytes agree
without masking, every other byte lies in one of 73 relocation fields, and the unwind program and the exception table (156 bytes, 24 rows) are equal.
`place.py` computes the 73 operands from the bound destinations in `records.json`; with them all 3,162 bytes are equal (`placed.bin`).
The destinations were found by reading #115; they are not predicted by the harness.

## Observations

- The only caller is 0x2a2c200, the eth_getCode handler (`RE-011-i3922-lock-scoped-rpc-handlers`). The function is the closure that the profiled lock runs inside its outer scope;
  the lock part is the one of `RE-015-i3921-profiled-reads-r2d-115`.
- The chain is the box at lock state +0x450. 0x3d48970 is called with chain+0x1c98 and a copy of the 20-byte address, 0x3d48830 with chain+0x25a0 and a 32-byte hash.
- A failed lookup counts as an absent row; its error is dropped (an error object, two string cases, two cases without an owner).
- An absent account names the empty code: the 32 bytes at 0x4585a0 are keccak256 of nothing.
- The reply is a `Bytes` cut to the original length (legacy analyzed code) or the whole buffer. A length beyond the buffer panics at `bytes/src/bytes.rs`:392:9,
  the version 1.11.1 of the crate. No code gives the static empty value.

## Source shape that decides the bytes

- The error drop sits in one helper for both lookups, and the hash is chosen in the method that makes the second lookup.
- The address is copied before the first lookup.
- bytes 1.11.1: its shared-buffer drop takes the data word by reference, which keeps a timing record on the stack. 1.12.2 gives other code.
- The two lookups are private to the crate that holds them, so the calls are direct. Public lookups are called through the GOT and add four bytes.

## Inferences

- The names `Db`, `account`, `code`, `DbError` and its cases are chosen here. The lookups have windows on main as reads of the EVM account and code tables.
- Owner evm-rpc: the closure is made by an evm-rpc handler and called by nothing else. No type name or location in the body names the owner.

## Unknowns and placeholders

- The harness bodies of 0x3d48970, 0x3d48830, `sampler::sample_one_in` (0x1562120) and `sampler::record` (0x4771f70) are placeholders, tied to the node by their place in the caller.
- `Arc<BytecodeInner>::drop_slow` comes out with 261 bytes instead of the 273 at 0x5bde820; it has a window on main and is not claimed here.
- The two tables of `Bytes` functions (0x6441d98, 0x6451328) are compared slot by slot with the functions registered at the five addresses of each.
- Which package revision defines the lookups and the order of the fields before chain+0x1c98 are not known.

## Reproduce

From the repository root with rustc 1.95.0 for x86_64-unknown-linux-gnu:

```sh
python3 -B research/work-items/RE-011-i3922-code-read-1226/verify.py --rebuild --controls
python3 -B research/work-items/RE-011-i3922-code-read-1226/place.py
```

`verify.py` alone replays the stored body. The build is offline; the crates that are not vendored in `src/` come from the local cargo registry at the versions of `Cargo.lock`.
`HLM_TARGET` moves the build folder. This record was made by cross-compiling on another host with the same compiler. The controls corrupt the stored body, a field, a binding,
a table, the unwind program or the exception table, and each must be rejected. `offline.log` holds the output.
