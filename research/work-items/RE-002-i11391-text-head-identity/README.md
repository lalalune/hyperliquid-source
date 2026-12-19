# RE-002 / #11391: identity of the nine functions after the #115 CRT entry block

- Component ID: `foundation` (build provenance: what follows the start-up code). The
  functions themselves belong to `abci`.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base: `origin/main` after `37947ed758`.
- Claim status: observation. No new window, coverage or gate. This packet checks that
  existing evidence answers the #11391 item "Identify the nine functions from
  `0x14193f0` to `0x1419df0`", and binds that answer to the bytes and the registry.

## Result

`0x14193f0..0x141a018` (the last function starts at `0x1419df0`) holds nine complete
`.eh_frame` FDEs, separated only by `int3` (`0xcc`) padding of 4 to 10 bytes. They are
first-party Rust, not start-up code. Each is already one registered `abci` window:

| FDE | Bytes | Identity | Evidence |
| --- | ---: | --- | --- |
| `0x14193f0..0x1419618` | 552 | ABCI buffered BLAKE3 leaf constructor | `RE-001-node115-abci-leaf-constructors` |
| `0x1419620..0x14196cb` | 171 | state-root leaf writer, 1 byte | `RE-009-node115-abci-low-root-writers` |
| `0x14196d0..0x14198f8` | 552 | ABCI buffered BLAKE3 leaf constructor | `RE-001-node115-abci-leaf-constructors` |
| `0x1419900..0x14199ac` | 172 | state-root leaf writer, scalar double (bit preserving) | `RE-009-node115-abci-low-root-writers` |
| `0x14199b0..0x1419a59` | 169 | state-root leaf writer, 8 bytes | `RE-009-node115-abci-low-root-writers` |
| `0x1419a60..0x1419c88` | 552 | ABCI buffered BLAKE3 leaf constructor | `RE-001-node115-abci-leaf-constructors` |
| `0x1419c90..0x1419d36` | 166 | state-root leaf writer, 4 bytes | `RE-009-node115-abci-low-root-writers` |
| `0x1419d40..0x1419deb` | 171 | state-root leaf writer, 1 byte | `RE-009-node115-abci-low-root-writers` |
| `0x1419df0..0x141a018` | 552 | ABCI buffered BLAKE3 leaf constructor | `RE-001-node115-abci-leaf-constructors` |

The constructors allocate a 0x798-byte state and a 32,768-byte buffer, and load the
BLAKE3 IV from `0x457ae0`. The writers emit the leaf's bytes into the hasher. Their
calls through local GOT slots and `_Unwind_Resume` are ordinary Rust code. Both
packets are prior work of the `abci` lane and are not credited here. The CRT entry
block before them, `0x1419300..0x14193f0`, is registered by
`RE-002-node115-crt-object-windows`.

## Reproduce

```sh
python3 -B research/work-items/RE-002-i11391-text-head-identity/verify.py
```

`verify.py` requires the target digest, the nine FDE extents from `.eh_frame`, `0xcc`
only between them, and exactly one registered window per FDE with component `abci`
and the evidence path above. A control moves one window end by one byte and must be
rejected. Nothing is executed.
