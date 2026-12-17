# Sparse reduction rows for three optional fields of the shared tagged payload

RE-009 / HL115-033. Linux x86-64 node #115, ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. All addresses are ELF virtual addresses. The input is already at the shared payload selected by the [tag dispatcher](../RE-009-node115-root-tag-payload-fields/README.md).

Earlier packets identified the [three option guards](../RE-009-node115-root-payload-presence/README.md), [individual writer widths](../RE-009-node115-root-presence-writers/README.md), and [seventh-field element slices](../RE-009-node115-root-child7-element/README.md). They stopped before combining descriptors into populated and omitted leaves. The Context option in #7347 is a different root path. The new Rust API returns three indexed rows for the existing reduction encoder. It accepts fixture bytes and a resolver for already captured vector data.

| Root index | Presence guard | Payload at optional child 0 when present |
| --- | --- | --- |
| 1 | dword at +0 equals one | A pair. Child 0 hashes the eight bytes at +8. Child 1 hashes zero bytes. |
| 5 | byte at +0xa1 equals one | Hash of the 16 bytes at +0xa2. |
| 6 | qword at +0x58 differs from 0x8000000000000000 | A three-child object. The first two leaves hash 20 bytes at +0x78 and eight bytes at +0x70. The third holds the ordered vector projection. |

The option wrappers always supply a second one-entry list. The relocated marker pairs contain pointers to little-endian qword one and zero and share the qword descriptor. On a fresh destination this gives child 1 in both outcomes. For an absent field the empty first list leaves child 0 uninitialized and the reducer omits its index. In contrast the inner unit on the present first field has a real descriptor. Its constructor thunk resolves to 0x141a020, setting up a fresh unkeyed leaf with zero buffered bytes. The 0x41d6980 status visitor returns 4 on this destination without writing. That initialized leaf survives and contributes the empty-input digest. See also the [separate empty-child case](../RE-009-node115-root-slot26-empty-child-reference/README.md).

For a present seventh field the input address and row count are at +0x60 and +0x68. The vector visitor builds one 0x20-stride pair per row, followed by the separate count descriptor. Every pair visits the **same** first destination of 0x41ae280. Its own two child buffers receive `row[8..28]` and `row[0..8]` respectively across all rows. This yields two ordered streams, with bytes 28..32 unused. An empty vector omits the grouped data child but retains its count leaf. The supplied resolver is used once for a nonempty vector on the present branch. It must return exactly the advertised count. This avoids using captured pointer values as host addresses.

## Reproduce offline

Run from the repository root with Capstone 5.0.7 in x86-64 Intel mode, python-blake3 1.0.8 and Python MessagePack 1.1.2:

```sh
python3 -B research/work-items/RE-009-node115-shared-presence-subtrees/verify.py
python3 -B research/work-items/RE-009-node115-shared-presence-subtrees/reference.py
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test shared_presence
```

[Captured comparisons](offline-log.txt) include all absent, present zero, a noncanonical absent dword tag, a present empty vector and nonempty vectors. The largest crosses the first 32 KiB leaf buffer boundary. Python computes the expected entire MessagePack encoding from logical values and independent libraries. Rust starts with raw bytes. Changing row padding preserves the result while reversing rows changes it. The checks assume a fresh capture and normal helpers, and establish conditional subtrees. The other six fields, the application names of these three, and an independently paired real-state export remain open.
