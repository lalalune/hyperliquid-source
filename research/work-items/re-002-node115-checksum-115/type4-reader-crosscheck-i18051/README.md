# RE-002 #18051 — Type-4 agreement across the integrated model and Rust reader

Storage, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source revision `ca6cc6eb7a01e7c64149258a9998c15f9f8ce4f0`.

## Evidence

The [writer](../type4-writer-i18051/trace.txt) passes L at 0x60e730a,
calls 0x616bd60 at 0x60e7325 and emits tag plus fixed32. The contiguous
[reader](../type4-block-length-i18051/trace.txt) passes L+1 at 0x6153850
and compares the word loaded at 0x6153858. Both paths call 0x61db650
with L, at 0x616bdf4 and 0x616bcf7 respectively. These are ELF VAs.
Linked traces include raw instructions, file offsets and FDE bounds.

The [previous comparison](../type4-library-vectors-i18051/vectors.txt)
recorded exceptions above 17 bytes on the old model and a packet failure
on the PR. The integrated source now returns 0x534b1adb for the issue's
100 bytes and passes the original packet unchanged. At L=99 the deliberately
incorrect helper length 100 gives 0x88e05d5c. The public Rust reader
accepts the former and reports the latter as a checksum mismatch.

## Implementation and comparison

[Results](results.txt) pin toolchain, source, lock and generated TSV hashes.
Each TSV row contains decimal L and tag followed by hexadecimal expected
and wrong-length words. Python uses system libxxhash 0.8.2 XXH3_64bits,
then the target's unsigned tag product and low-word XOR. It compares all
64 helper bits, both dispatcher outputs and the separate empty-input bypass.
Rust independently builds the payload from (7i+L+1) modulo 256 and exercises
node115-db OfflineBlockReader::read_stored_block with offset 3, selector 4
and a five-byte trailer. This invokes the existing twox-hash 2.1.5 dependency.
Tags 0, 1, 25, 128 and 255 are byte fixtures without decompression.

## Reproduce

From the repository root, assertions enabled. Only the offline source build
and driver run. The node is read as data. Scratch files stay under work.

```sh
p=research/work-items/re-002-node115-checksum-115/type4-reader-crosscheck-i18051
mkdir -p work/i18051
bash "$p/replay.sh" > work/i18051/results.txt
diff -u "$p/results.txt" work/i18051/results.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_checksum115 tests.test_checksum115_identity
```

## Results and limitations

275/275 full helper words matched for L=0..256 and ±1 around and including
512, 1024, 1088, 2048, 4096 and 65536. Each Python API passed 1376/1376.
Rust accepted 1375/1375 frames with matching payload and tag. Four controls
per frame gave the expected errors in 5500/5500 cases. Focused tests passed
33/33. No production edits, target execution, masks, compiled identity,
registration or full gate. Actual file selection and exhaustive equivalence
remain open. Next trace the footer selector into a specific block fetch.
