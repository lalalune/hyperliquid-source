# RE-010 #3925 · Reverse ownership insertion before the creation assertion

Vaults, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`. MIT. Static observations
and synthetic transitions only. No captured execution.

## Reproduce

From the repository root with Python 3.12.3 and GNU objdump 2.42.

```sh
set -eo pipefail
p=research/work-items/RE-001-i3925-subaccount-create-ownership/reverse-insert
python3 -B "$p/replay.py" | cmp - "$p/offline.log"
bash "$p/dump.sh" | cmp - "$p/raw.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence and comparison

The parent modeled insertion and injected the previous-value flag. Here
tools/x86_115.py decodes the target from ELF VA 0x366aa68 with a synthetic
aligned frame, child at rsp+16, tracker in r15 and incoming master in r14.
The log binds three complete FDE extents and hashes. Raw Intel disassembly
omits unrelated symbol annotations. The only modeled call is 0x4717440
which checks the seeds and child and supplies a fixed colliding hash.

Creation passes tracker+72 and rsp+48 through 0x47159b0 to 0x3ece840 at
0x47159f3. The 32-bucket fixture starts at slot 30. Two equal fingerprints
force the loop to compare full keys. At 0x3ece8f5 the index becomes 48*i,
with a 16+4 comparison at +8 and +24. For index one the old master at
+28..+47 goes to output+9..+28 before replacement at 0x3eceb51 and
0x3eceb5a. The returned index and tag at +0 and +8 reach the test at
0x366aa7e. **The new owner is already stored on the assertion edge**
at 0x366ac25. This is a forced internal state. Earlier admission checks
may exclude it and transaction rollback is outside this trace.

## Results and limits

All 22/22 fixtures pass. One hit preserves counts. Each of 20 single-byte
key differences appends row two, writes slot zero and its control mirror,
decrements growth left, increments both lengths and reaches 0x366aa89.
The absent payload retains poison. A corrupt index equal to length reaches
0x3ecebc1 with (2,2) before any checked mutation. All eight single-byte
instruction changes fail their specific checks. The visited list includes
stop PCs. Only the compared regions are checked. Growth, rehash, panic
delivery and the forward 64-byte append are excluded. No new Rust build,
masks, helper identity, registration or gate requested. The three bodies
already have catalogue records. Next test both lookup consumers on the
actual resulting buckets without the existing modeled index search.
