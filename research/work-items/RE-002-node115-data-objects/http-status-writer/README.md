# RE-002 #11363 HTTP/1.1 status digits

Foundation dependency data, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static only.

## Evidence

Change types: non-ui
Test results: Python 3.12.3, Capstone 5.0.7, rustc 1.95.0 (59807616e), GNU binutils 2.42. Two identical objects and all controls passed.
Proof of change: Parent objects.tsv.xz reports 0/2700 compared at ELF VA 0x61ac0b. The independent no_std decimal generator in replay.py matches 2700/2700 with no masks. Propose this .rodata range using digits.txt offset zero, extracted from rustc. Only the other copy at 0x486995 already has a data registration.
Runtime logs: records.json preserves compiler disassembly, hashes, target instructions and alternate displacement.

## Reproduce

From repository root, with the above tools, no Cargo dependencies or execution of the target.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/http-status-writer
python3 "$p/replay.py" > work/status.json
cmp work/status.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Decode from FDE start 0x2e5ef30 (exclusive end 0x2e61e64), .text file offset VA minus 4096. The earlier trial start 0x2e5f780 was inside the comparison at 0x2e5f77f. The retained slice starts at the HTTP/1.1 immediate. Following a space, the writer branches away for unsigned values <=99 or insufficient capacity, subtracts 100 and triples the zero-extended low word. It copies byte 2 then word 0 and advances length by three. For inputs 100..999 these are the ASCII digits at both endpoints and throughout. An upstream upper bound remains unproved.

Rustc -O --crate-type=lib --emit=obj emits PC32 at +10. Applying S-4-P with S from the RIP reference (.rodata VA equals file offset) and P=0x2e5f7a6 matches 11 consecutive bytes from 0x2e5f79f. The four-byte word-load instruction also matches separately. Shifting data by either one row or flipping first, middle or last byte fails. The other copy passes content comparison and fails PC32.

## Results and limitations

No code registration, gate change, exact crate attribution, helper closure or prediction of final placement. Next trace the producer of the u16 at +0x68.
