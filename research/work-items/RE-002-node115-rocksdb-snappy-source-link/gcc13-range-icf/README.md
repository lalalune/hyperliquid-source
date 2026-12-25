# RE-002 #11391 · Can LLD fold the two RocksDB string ranges?

Foundation / native libraries, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c. Static analysis only.

## Reproduce

From repository root with make fde-index outputs, Python 3.12 with assertions,
Ubuntu GCC 13.3, binutils 2.42 and rustc 1.95.0 bundled LLD 22.1.2 run

    p=research/work-items/RE-002-node115-rocksdb-snappy-source-link/gcc13-range-icf
    python3 "$p/replay.py" > work/icf91.log
    cmp work/icf91.log "$p/results.txt"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

The sibling gcc13-string-guards MIT probe and its verified PLT addresses
are inputs. Installed libstdc++ terms remain unchanged. The script records
versions, probe and object hashes, target and linked bytes and caller records.
It compiles and links offline in temporary work directories. No execution.

## Evidence and comparison

The previous comparison placed clones independently. Here each link fixes
only the first text address and external destinations via --defsym. LLD
chooses the second placement. The GCC function sections have 16-byte
alignment. In external_sst_file_ingestion_job.o and meta_blocks.o the
target has two separate 163-byte FDE-covered bodies apiece, spaced 176
bytes apart at 0x5ebadb0/0x5ebae60 and 0x6182b10/0x6182bc0. File offsets
are VA minus 4096. Replay checks caller hashes and FDE extents against
the parent comparison and resolves each R_X86_64_PC32 field using the
new symbol value at the existing caller location. Shifting each destination
one byte rejects all 71 edges. No masks or padding credit.

| LLD ICF | Distinct matching placements | Raw body bytes | Incoming edges |
|---|---:|---:|---:|
| none | 4/4 | 652/652 | 71/71 |
| safe | 4/4 | 652/652 | 71/71 |
| all | 2/4 | 326/652 | 68/71 |

## Limits

Unrestricted all folds the const helper into the mutable helper in each
probe, losing two ingestion calls and one metadata call. This excludes that
configuration for these inputs. Safe and none remain viable. Different
section grouping, address significance metadata or explicit keep-unique
constraints could change the result. Caller placement, PLT placement and
provider execution are outside this test. Two clean builds compared by cmp.
No new text windows or gate. Next compare the compiler unwind records.
