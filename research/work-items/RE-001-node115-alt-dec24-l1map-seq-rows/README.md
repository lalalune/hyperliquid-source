# RE-001 node #115: six MessagePack readers of two address-keyed maps (foundation-alt, Dec 24)

Component `foundation`. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses.
Static analysis and compilation only; nothing from the node is executed. No progress gate changes.

Question: why do these readers differ from the matched readers of the same `L1Map` visitor? The packet
[vote-actions](../RE-001-node115-l1map-rmp-visitors-vote-actions/README.md) left 0x5996930 and 0x59c6ff0 open.

## Result

| Start | Bytes | Raw equal | Reader |
|---|---:|---:|---|
| 0x5977f50 | 964 | 904 | `visit_map`, `Ipv4Addr` to a struct of text and number |
| 0x59825e0 | 763 | 716 | `visit_map`, `NodeIp` to a number |
| 0x5995f20 | 743 | 689 | `visit_seq` over a byte string, first map |
| 0x5996930 | 517 | 483 | `visit_seq` over an array, second map |
| 0x59c13f0 | 705 | 657 | `visit_seq` over an array, first map |
| 0x59c6ff0 | 579 | 539 | `visit_seq` over a byte string, second map |

Six complete `.eh_frame` functions, 4,271 bytes. All bytes outside the recorded relocation fields are equal, each
field resolves to the address bound to its symbol in [cases.json](cases.json), and unwind programs and exception
tables are identical.

## Observations

* These six keep the row pointer in a register across the decoder call and reload it only after the vector grows. The
  matched readers reload it for every row. The compiler may keep it only if it knows that `RawVec::grow_one` does not
  capture its argument, and it learns that only where `grow_one` is compiled in the same codegen unit.
* The six still call `grow_one` through the GOT, and `from_unique_rows` directly. For a library crate at this
  optimization level rustc 1.95.0 gives default visibility to generic functions marked `#[inline(never)]`, such as
  `grow_one`, and hidden visibility to the others. So the readers come from a library crate, and `from_unique_rows`
  is not marked. With the mark, the harness differs from the node in exactly that call.
* The rows are copied before `from_unique_rows`, which is then in another unit than the reader. In a binary crate with
  the serde code next to the map, the copy is elided and 0x5996930 has 479 instead of 517 bytes.
* Each decoder calls two sequence readers of one map: 0x4ba7443 and 0x4ba7758 for `NodeIp`, 0x4be93b3 and 0x4be96c8 for
  the other map. The second call is the byte-string path of rmp-serde.
* The type name `NodeIp` (0x93a9f1) and the expectation `IPv4 address` (0x91b2f0) are read from the node by `verify.py`.

## Limits

* `Named` is a stand-in: a text and a 64-bit number, decoded by 0x4941f00, which the registry has as a reader of the
  `FirewallEntry` family. Its field names and order are not claimed. The name `L1Map` comes from earlier packets.
* The unit count of 4 and the three maps that are not compared only arrange codegen units. They say nothing about how
  the node was built.
* 0x5981140 and 0x5987bc0 (maps of two `Unvalidated` values) are not claimed: in the closest build one store is in
  another place. 0x59bff80 is not claimed either.
* Called functions are bound by address and are not compared here. The allocator is a shim with the call shape of
  jemalloc; its symbols are never linked.

## Reproduce

From the repository root, rustc 1.95.0. `harness/Cargo.lock` has no registry entry. `--rebuild` compiles twice, each time
with a new empty `CARGO_HOME`, and requires equal functions.

```sh
p=research/work-items/RE-001-node115-alt-dec24-l1map-seq-rows
(cd $p && sha256sum -c MANIFEST.sha256)
python3 -B $p/verify.py --self-test --rebuild
python3 -m unittest tests/test_foundation_alt_dec24_l1map_seq_rows_115.py
```

`offline.log` holds the output.
