# RE-011 #3918 Integer read ABI

Component evm. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fe71825b43060c8a666a049b3f00ecc68cb31054. Which integer
widths and malformed inputs do the read callbacks distinguish?

## Reproduce

At the packet commit from repository root on Linux x86-64, using the
versions in offline.log and unchanged src/evm/Cargo.lock, run

```sh
p=research/work-items/RE-011-i3918-precompile-routing/read-abi-integers
bash "$p/replay.sh" >/tmp/abi.log && diff -u "$p/offline.log" /tmp/abi.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Test results: cargo test --offline --locked --manifest-path src/evm/Cargo.toml --target-dir /tmp/evmt passed 11 baseline tests. Replay passes 13 per profile plus 118208/118208 static oracle cases per profile.
Proof of change: src/evm/src/system.rs previously classified families only. decode_integer_read now produces typed tuples and separates truncation from noncanonical padding.
Runtime logs: offline.log records complete decoder disassembly with bytes, error helper normal paths, FDEs, 12 direct calls and linked error descriptors. Only local builds execute.

ELF VAs. Sibling dispatcher-placement replay authenticates table and callback
bounds. calls.py follows direct calls within them. The descriptors at
0x79ef30, 0x79f038 and 0x79ffb0 are referenced by error builders returning
tag 0. The decoder length branches return tag 1 before padding validation,
including 0x389706e before 0x38970df. Success writes tag 12. Reads stop at
the tuple boundary. Mask 0x454f90 selects bytes 0..6 and 15, joined with
16..23. Scalar checks cover 7..14. The uint32 path additionally folds
24..27 into the zero test at 0x3896f7d. Bswap selects the final four
or eight bytes. The address checks cover bytes 0..11 and two stores
preserve 12..31. Payload names are inferred. oracle.rs uses the extracted
schemas and call keys for single-byte sweeps including a trailing byte,
plus every short length with dirty padding.

## Results and limitations

No compiled identity, allocation failure, unwind, generic decoder, gas or
whole component claim. No masks or registration requested. Next trace
0x38e35f0 after the decoded index reaches its state lookup.
