# RE-009 #3923 — ABCI fixed-record decode boundary

Component `transport`, offline ABCI stream codec in
`src/net-utils/{src,tests}/stream_protocols.rs`. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference source `cb5d87e593b8620018991e97796ff8e5b3479320`.

## Evidence

[Selected linked ELF VAs and bytes](target.log) extend the [parent
dispatch record](../records.json). Kind0 reads its hash at 0x5821dd9.
The tag 2 branch at 0x582b565 calls 0x4e05c10, which passes the same
decoder to 0x5968840 three times, checking each result. Calls at
0x5968872 and 0x596888a both reach 0x5821340 before the 2048-byte
read at 0x59688a2. The existing [pair packet](../../RE-005-node115-serialization-u8x2048-usize-pair-decode/README.md)
covers the record body.

With a limit, 0x5821354 adds eight, stores the charge and branches
on unsigned <= before inspecting input. With nine bytes available,
marker 254 selects entry 3 at 0x935bec (base + 0x4eeb809 = 0x58213f5).
Marker 255 branches to 0x582140d. Neither error advances the cursor.
At eight bytes the indirect call through 0x64e7f80 reaches 0x5822710
and consumes one byte first. Entry 3 at 0x935c34 resolves to 0x582281c
and 255 branches to 0x5822834. In both paths the helper through
0x64e7f78 writes error bytes (3,5,4) or (3,5,12).

## Interpretation and controls

The fork maps expected 5 to Usize, with found U128 or Reserved.
Use its existing Record decoder for both words and the bulk read.
The public fields remain u64. The original u64 reader would select
U32 on the fast path and U64 on the slow path. The tests cover both
words, both markers and both cursor outcomes.

The empty-blob Kind0 prefix costs 4 + 8 + 8 + 4. Two complete records
and the third pair bring the charge to 24 + 2 × 2064 + 16 = 4168.
With a final 255, a 4167 budget fails on charge and 4168 reaches the
marker error. The plain 4106-byte payload leaves the following frame
at offset 4111 in both cases. This checks the offline adapter's frame
isolation. No native connection recovery policy is inferred.

## Reproduce

From repository root, GNU binutils 2.42, Python 3.12.3, Cargo and rustc
stable 1.97.1, default test profile with committed locks. The selection
uses unwind extents for disassembly and omits symbol annotations.

```sh
make index fde-index
elf=artifacts/node/115/hl-node
sha256sum "$elf"
readelf -rW "$elf" | grep -E '064e7f78|064e7f80'
objdump -s --start-address=0x935bec --stop-address=0x935c44 "$elf" | sed 's/ *$//'
for start in 5821aa0 5821150 5821250 582b520 4e05c10 5968840 58214b0 5821340 5822710 5822700; do
    end=$(awk -v s=0x$start '$1==s {print $2}' work/index/node-115-fde.tsv)
    objdump -dwMintel --start-address=0x$start --stop-address=$end "$elf"
done | sed 's/ <.*//' | grep -E '^ (5821(ae8|b0c|b26|db4|dd9|164|264)|582b(546|56.|576)|4e05c(4b|56|60|65|9d|a0|a5|aa|e2|e5)|59688(72|7b|7d|87|8a|93|95|a2)|58214(c9|d0|d4|d7)|58213(4[1ae]|5.|6[19d]|7[17a]|8[b1]|9.|a[14]|e[1a]|f[8d])|58214(02|10|15|1a)|58227(1[158ad]|2[159c]|3[07]|[56].|71|74)|58228(1f|24|29|37|3c|41)):'
export CARGO_TARGET_DIR=work/re009-3923/target
cargo +stable test --quiet --locked --offline --manifest-path src/net-utils/Cargo.toml --test stream_protocols -- --test-threads=1 --format pretty
cargo +stable test --locked --offline --manifest-path src/bincode-fork/Cargo.toml --test abci_hash --test abci_stream --test bulk_prefix
python3 -B -m unittest -v tests.test_stream_protocols_115 tests.test_serialization_u8x2048_usize_pair_decode_115
```

[Before](before.log) uses the base implementation with the new tests
(6/8 pass, exit 101). [After](after.log) uses the same checkout with
the decoder change (8/8 pass, exit 0). Both logs show the parent HEAD
and test stdout, excluding dependency warnings. The related fork tests
passed 8/8 and static checks 7/7. No captured execution, new compiled
comparison, ABI or progress claim. The next question is which limit
the native caller supplies to this decode path.
