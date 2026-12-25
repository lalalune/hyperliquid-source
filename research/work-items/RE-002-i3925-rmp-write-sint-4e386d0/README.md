# RE-002 3925: rmp write_sint 0x4e386d0 (matches outside relocation fields)

Linux x86-64 node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses. Static analysis and
independently built Rust only. rustc 1.95.0 (59807616e 2026-04-14), opt-level 3, overflow checks, ThinLTO.

## Result

`[0x4e386d0, 0x4e38f61)` (2,193 B, 528 instructions) is
`rmp::encode::write_sint::<&mut rmp_serde::encode::FallibleWriter>`, compiled from the unmodified rmp 0.8.14 and
rmp-serde 1.3.0. The rebuilt function has the same length and the same bytes as node 115 outside the ELF relocation
fields: 2,124 of 2,193 bytes are raw-equal, the other 69 all lie in the 23 masked relocation fields (92 bytes), 0
differing non-relocation bytes. `packet.py --verify` rejects all 2,101 one-bit changes of the other bytes
([offline.log](offline.log)). The window is `node115-vendored-rmp-write-sint-4e386d0` in
`research/byte-windows/five-vaults-1225.json`, component `foundation`, dependency `vendored-crates`. The range had none
before. It was the last direct callee without a window of the functions that
[RE-001-node115-vaults-binary-inventory](../RE-001-node115-vaults-binary-inventory/README.md) gives to vaults (called by
`0x4d7f3b0`).

Masked fields are not predicted by a link. Each value is decoded from node 115 and its destination compared with the
function that the object names (`census.json`):

| Destination | Fields | Here |
| --- | ---: | --- |
| `0x5963a10` do_reserve_and_handle, `0x5963740` try_reserve, `0x57cdef0` write_marker, `0x57d0250` write_u8 | 12 | equal function |
| `0x5963650` finish_grow | 8 | **differs**: 382 B here, 233 B in the node |
| `0x57d0510` write_u16, `0x57d0750` write_u32, `0x57d08e0` write_u64 | 3 | **differ**: 393, 391, 400 B here, 402, 397, 410 B in the node |

The four that differ are bound by their place in this function only. They have windows of their own in the registry.

## What decided the bytes

Other arrangements of the same source gave 2,092 to 2,242 bytes. Two properties of the code unit decide the rest:

- The unit that holds `write_sint` also holds a vtable of `std::io::Error`. Then the address of that type's drop function
  is taken, LLVM's argument promotion leaves it alone, and the marker in the result is stored as one byte. Without it the
  marker is stored as eight bytes (negative control in the log: 2,229 B).
- `write_u8` to `write_u64` are compiled in another unit. Then their writer argument stays a reference to a reference
  (`mov rdi, rsi`). In the same unit it is promoted (2,196 B, 525 of 528 instructions equal).

`harness/users/src/lib.rs` arranges both: `boxed` makes the vtable, and ten small functions give its module the size at
which rustc puts it beside `rmp::encode::sint` with 4 units. That is an arrangement of the harness, not a finding about the
node's crates. The first property is a likely one of the node's own unit, because it explains these bytes with an
ordinary use of `io::Error`.

The same build also gives a 1,115-byte `write_sint` for `Vec<u8>` with the bytes of `0x4e38270` outside relocation fields,
at plain opt-level 3. [RE-002-i3929-rmp-signed-writer](../RE-002-i3929-rmp-signed-writer/README.md) needed opt-level 2 and an
extra pass for it. It has a window already, so nothing is registered for it here.

## Limits

- The version 0.8.14 is that of the probe. Whether other versions give the same bytes in this arrangement was not tested.
- No behavior was run. No gate is changed.

## Sources

rmp 0.8.14, rmp-serde 1.3.0 (MIT), byteorder 1.5.0, num-traits 0.2.19 and paste 1.0.15 are the vendored copies in this
repository; serde 1.0.217 comes from the cargo cache (`harness/Cargo.lock`). The harness and scripts are MIT.

## Reproduce

```sh
p=research/work-items/RE-002-i3925-rmp-write-sint-4e386d0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
bash $p/rebuild.sh "$(mktemp -d)"
python3 -B $p/packet.py --verify
python3 -m unittest tests.test_rmp_write_sint_4e386d0_115
```
