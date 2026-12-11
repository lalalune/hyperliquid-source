# Begin-block funding sample writer

HL115-056 / RE-014, Linux x86-64 release 115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Source base `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`. [#5390](https://github.com/lalalune/hyperliquid-source/pull/5390) ends at the returned premium list and explicitly excludes its callers. [#6632](https://github.com/lalalune/hyperliquid-source/pull/6632) starts at the stored samples the rate helper reads and subsequently resets. This packet follows the list into those stored vectors and identifies its interval gate. The external key, binary64 bits and visitation order are preserved.

## Producer and consumer

* In 0x54a9c70 and 0x54b66b0 the selected paths project a signed millisecond value and clamp it at zero. They divide it by the owner word at +0x4cd8 or +0x4168. Both the 32-bit fast division and the full-width division reach the same unsigned strict comparison against +0x4ce0 or +0x4170. A new quotient is written before the row loop. Equality, older times and repeated calls within the interval skip it. A jump over many buckets executes one pass. A nonzero divisor is the source precondition; configuration defaults and the divisor writer are still unknown.
* The first layout loads paired arrays from owner +0x4638/+0x1338, the second from +0x3ac8/+0x7c8. Within each pair rows have sizes 512 and 1296. Both callers pass the 512-byte row plus 0x18 into a bridge context. At 0x54aaca4 and 0x54b76c4 the two wrapper calls reach the #5390 bridges at 0x5b32afa/0x5b326ea. The scalar fold's native 24-byte projection (0x24e5e57..ed9) associates tag zero with a produced premium and tag one with the original oracle word on absence.
* The caller reads the wrapper-returned pointer and length, then visits key at +0, tag at +8 and word at +16, stepping by 24. Tag zero addresses the **512-byte row +0x138**. Both callers pass the unmodified key into 0x4dc3d30 and then materialize the per-key descriptor with 0x4da7a60. On a logical miss it supplies the initial empty vector words (0,8,0). Its selected flat and tree branches address a descriptor at physical row +8 or at node +0x60+24*index. The caller grows on capacity equality, writes the payload as one qword at pointer+8*length, then increments length. Tag two terminates that row's list. Other tags pass key and word to 0x4dd9ad0 only when the paired metadata row +0x378 equals 0x8000000000000000. Its occupied path replaces the old word; there is a separate vacant insertion.
* The later read path at 0x2bdfc0c loads the **same second-layout arrays**. At 0x2bdfc7a..cdc it passes its 512-byte row+0x18 to slot 0x64e7898. Target 0x44d8590 reads that pointer+0x120, hence the identical row+0x138. The known reset subsequently zeros each vector length at 0x2bdffa4. The exchange test starts with a real reconstructed premium book calculation and uses the same logical row in the rate reader and reset. The two outer owners' offsets differ; their interior record operation agrees.

Inputs are already materialized typed rows, a normal-return bridge list and a projected signed millisecond value. Thread scheduling or order across bridge partitions, allocator failure, physical map migration and earlier wall-clock acquisition are outside this claim. The verified order is that of the returned list actually consumed.

## Reproduce offline

From the repository root with the pinned artifact, Capstone 5.0.7, Python 3.12 (standard sqlite3), and Rust 1.95:

```sh
python3.12 research/work-items/RE-014-node115-funding-sample-writer/verify.py
python3.12 research/work-items/RE-014-node115-funding-sample-writer/check_reference.py
cargo test --locked --offline --manifest-path src/exchange/Cargo.toml --test funding_premium_sample_writer
cargo test --locked --offline --manifest-path src/node115-funding-read-reset/Cargo.toml
```

The independent SQLite projection selects source records before the first terminator, groups sample words by key and sequence and uses a window query for the final auxiliary word per key. It compares all raw bits, including arbitrary NaN payloads, against the compiled source for 7,374 records over 240 cases. This is a synthetic differential check. The ELF trace supplies the separate evidence for the actual producer, owner and writes. The exchange test follows reconstructed order-book impact through premium collection, interval admission, stored rate, reset and refill.
