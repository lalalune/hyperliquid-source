# RE-010 #3925 · Vaults and subaccounts, child lookup after relocation

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9cfe8bce87cbbe158d20f63d8fe5c0bfdb4d82cf. MIT.

## Reproduce

From repository root, work/ present, Python 3.12.3, GNU binutils 2.42
and rustc 1.95.0. Static interpretation, synthetic fixtures, only the
independent Rust models run natively.

```sh
set -eo pipefail
q=research/work-items/RE-001-i3925-subaccount-create-ownership/child-moved-lookup
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence and comparison

[Joint growth](../child-dual-growth/) stopped at the handler join.
[Replay](readback.py) now uses the resulting state+0x968 descriptor
without rebuilding either buffer. It calls the interpreted ELF lookup
FDE [0x26fe6d0,0x26fe80c) directly with the index descriptor, synthetic
hash and a key pointer, row pointer and length triple. This is a fixture
call, with no claim about subsequent handler dispatch. The returned
pointer minus eight addresses a reverse qword containing the row ordinal.

At 0x26fe75b..0x26fe762 the ordinal is scaled by 96. The vector compare
at 0x26fe768 reads row+72 and the dword load at 0x26fe778 reads row+88.
Keep hash constant and flip bit seven separately in every address byte.
For pre-existing keys also substitute the old fixture buffer filled with
0xde. [Log](offline.log) includes exact lookup disassembly, Rust double
build hashes, allocation traces and returned qword offsets from the new
allocation in logical row order. Growth hooks and independent Rust row
and index comparisons are inherited from the joint replay.

## Results and limitations

20 relocated states across five bucket sizes, two hash patterns and
immediate or retry success. 452/452 correct ordinals, 400/400 changed
addresses missed, 432/432 old-buffer controls missed. Descriptor, index
and live rows unchanged after each query batch. These observations cover
key matching only. No authorization, compiled window, mask, registration
or gate claim. Next trace deleted controls through in-place reclamation.
