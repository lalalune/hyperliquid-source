# RE-002: names for the two secp256k1-sys copies

- Component: foundation as research allocation only; every window is tagged `native-libraries`. Issue #3929.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation. No new windows and no byte credit. This corrects labels only.

The node links two versions of the C library. 17 functions have identical bodies in both, so an earlier census labelled
all 34 windows with the 0.10.0 name and "one of 2 identical copies".
[RE-002-node115-secp-c-link](../RE-002-node115-secp-c-link/README.md) had already placed both builds from source and
matched them raw-equal, with one symbol per address. This packet copies those symbols into the 34 labels (34,100 bytes).

In address order the 103 functions form two unbroken blocks: secp256k1-sys 0.10.0 (`v0_10_0`) and, from `0x632b950`,
0.11.0 (`v0_11`). The 17 windows in the second block named the wrong crate version.

```sh
python3 research/work-items/RE-002-node115-secp-copy-names/names.py verify
```

Output is in [offline.log](offline.log). The check needs only committed files.

Limit: 34 other native windows still carry "one of N identical bodies" (blst 12, RocksDB 15, zstd 5, jemalloc 2). No committed
record gives their symbol by address.
