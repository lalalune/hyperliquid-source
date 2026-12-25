# RE-002 #11391 · Which GCC unwind settings survive identical helper code?

Foundation / native libraries, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base af729a8cdf6b2c14b69d13eb733db55f72b631a8. Offline, no captured execution.

## Reproduce

From repository root with make fde-index outputs, Python 3.12 assertions on,
Ubuntu GCC 13.3 and binutils 2.42 run

    p=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-range-unwind
    python3 "$p/replay.py" > work/unwind91.log
    cmp work/unwind91.log "$p/results.txt"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Uses the sibling gcc13-string-guards MIT probe with installed libstdc++
headers under existing terms. Results include tool versions, source, object
and section hashes, and raw before/after bytes for the default configuration.
Two independent builds of the matrix gave identical logs.

## Evidence and comparison

The previous probe compared text only. All five options below keep the
three unrelocated code sections byte-identical (163, 163, 117 bytes).
The first four even produce identical objects.

| Added GCC flags | Complete matching FDEs |
|---|---:|
| default | 33/33 |
| -fno-exceptions | 33/33 |
| -fno-asynchronous-unwind-tables | 33/33 |
| -fno-asynchronous-unwind-tables -fno-exceptions -funwind-tables | 33/33 |
| -fno-asynchronous-unwind-tables -fno-exceptions | 0/33, no .eh_frame |

The parent records identify 30 mutable ranges, two const ranges and the
vector destructor. For example calls at 0x5ebb616 and 0x5ebde33 enter
0x5ebadb0 and 0x5ebae60. See gcc13-range-icf for their instruction bytes.
The first FDE at 0xffca30 encodes a 163-byte extent, the second starts
at 0xffca64. Both refer to the 24-byte zR CIE at 0xca6ed8. Unwind VAs
equal file offsets here. Text file offsets are VA minus 4096.

Replay selects GCC records by .rela.eh_frame section symbol and checks
the object size against the indexed target range and parent text hash.
For FDE address F and function S it resolves the CIE distance F+4-CIE
and PC32 S-(F+8). All other bytes come from GCC unchanged. It also checks
both signed header displacements relative to 0xb9ea40 at the known index.
No masks. Independently flipping one bit at each of offsets 4, 8, 12 and
18 breaks equality in each frame (CIE, PC, extent and CFI).

## Results and limits

Controller candidates are the 32 x 52-byte range FDEs and one 56-byte
destructor FDE (1,720 bytes). Each results.txt input line identifies the
text VA and FDE VA followed on the next line by linked and target hex.
The shared CIE and 264 bytes of index checks are context only. Placement,
CIE sharing and index order are inputs. No new text or full gate claimed.
The absence of unwind tables rules out the last probe despite unchanged
text. The remaining settings cannot settle package-wide exception policy.
Next test a cleanup-bearing RocksDB function with a personality and LSDA.
