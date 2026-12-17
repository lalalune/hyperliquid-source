# RE-001 #3906 · What bytes survive error construction, move and copy?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `a89598fed505957293f75aed2022943e91a29e43`. Foundation utilities.
This is a static observation of two caller arms and their status helpers,
with an independent Rust semantic comparison. All addresses are image VAs.

## Blocker and result

On `b2b359fc7043d566882c8cf17ad3164bed4bceb6` the empty-slot harness in
`tests/test_take_record_4e420_115.py` recorded a 68-byte fourth argument
and required a Rust file name. Its model could not express the zero-length
second argument. The slot-replace model also labeled the pointer as a path.
The string tracker in `tools/record_copy_4fce0_115.py` preserved all of
`a\0b` even for a C-string copy. Those observations are retained in
[before.txt](before.txt). The three models and their tests now distinguish
the counted input from a later string copy. Existing packets for
`take-record-4e420`, `slot-replace-4cc80` and `record-copy-4fce0`
retain the original captures. This supersedes the path interpretation.

## Target observations

[static.txt](static.txt) gives all six half-open FDE ranges, full body
hashes, matching symbol names, PLT resolutions, selected raw instructions
and literal bytes. Names are inferred from the same-address, same-digest
rows in [the RocksDB source comparison](../RE-002-node115-rocksdb-snappy-source-link/linked-comparison.json).
The branch and data evidence is independent of those names.

| Caller and branch | Constructor call | ESI | RCX points to | R8 points to | State including final NUL |
| --- | --- | ---: | --- | --- | ---: |
| EndTrace, null at source +0x650 | 0x5d4e563 | 5 | (0x43c424, 22) | (0x4376fd, 0) | 23 bytes |
| GetStatsHistory, null R8 | 0x5d4ce43 | 4 | (0x960ee0, 32) | (0x4376fd, 0) | 33 bytes |

Both arms clear EDX and R9D. ESI is the code (IOError or InvalidArgument),
DL the subcode and R9B the severity. Each pair occupies two stack qwords.
At `0x61cf688..0x61cf6ac` the constructor reads the lengths, selects the
primary length alone when the second is zero, and writes the scalar fields.
It allocates one more byte and copies the counted primary bytes. Only the
taken edge at `0x61cf6e2` writes the little-endian separator `3a 20`, reads
the second data pointer at `0x61cf749` and copies the detail. Both paths
write a NUL and install the allocation at +8. No byte following 0x4376fd
can contribute to these two results.

GetStatsHistory constructs directly in the output buffer. EndTrace constructs
at RSP+0x20 then calls `0x5d49b10`. The helper tests for self-assignment,
moves the six scalar bytes and state pointer, clears the source and releases
any old non-null state. The native entry locks before the first output store.
Rejecting invalid arguments before locking is a Python input guard only.

The separate copy constructor at `0x5d4fce0` zeros destination +8 before
testing source +8. A null state skips copying. A live state goes through
`0x61cf610`, which calls strlen, allocates length + 1 and passes that count
to __strncpy_chk. An embedded NUL therefore survives construction and move
but ends the copy. A non-null empty string still gets a distinct allocation.

## Reproduce

From the repository root on x86-64 Linux. Python 3.14.10, Capstone 5.0.7,
GCC 16.2.1 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
Requires the pinned artifact and the in-tree RocksDB 8.1.1 sources.
The local C++ comparison uses `db/db_impl/db_impl.cc` lines 1014 and 5818
as caller references, `util/status.cc` and the public Slice and Status
headers under their upstream license (see `LICENSE.Apache` and `COPYING`).
The compiler option for cstdint supplies uint32_t on this toolchain.
Only newly built local probes run. The captured executables stay offline
and are read solely as data.

```sh
set -eu
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
W35=research/work-items/RE-001-node115-end-trace-status
D35=src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb
P35=work/end-trace-115
mkdir -p "$P35"
sha256sum -c "$W35/inputs.sha256"
python3 "$W35/verify.py" > "$P35/static.txt"
cmp "$W35/static.txt" "$P35/static.txt"
g++ -include cstdint -std=c++17 -O2 -ffunction-sections -fdata-sections \
  -Wl,--gc-sections -I"$D35/include" -I"$D35" "$W35/oracle.cc" \
  "$D35/util/status.cc" -o "$P35/status-cc"
"$P35/status-cc" > "$P35/oracle.txt"
for opt in 0 3;do
  rustc +1.95.0 --edition=2024 -Coverflow-checks=yes -Copt-level="$opt" \
    "$W35/status.rs" -o "$P35/status-$opt"
  "$P35/status-$opt" > "$P35/rust-$opt.txt"
  cmp "$P35/oracle.txt" "$P35/rust-$opt.txt"
done
cmp "$W35/expected.txt" "$P35/oracle.txt"
python3 tests/test_take_record_4e420_115.py
python3 tests/test_slot_replace_4cc80_115.py
python3 tests/test_record_copy_4fce0_115.py
python3 research/work-items/RE-001-take-record-4e420-115/slot-reload/replay.py
for x in take-record-4e420 slot-replace-4cc80 record-copy-4fce0; do
  python3 "research/work-items/RE-001-$x-115/verify.py"
done
```

## Comparison and limits

[expected.txt](expected.txt) is the complete C++ output. Each row gives
code, subcode, severity, expected byte count with terminator, moved bytes
and the copied C string with terminator. Both Rust builds reproduce every
row with no masking. The tests cover the two errors, a nonempty backing
array exposed at length zero, embedded NULs in either input, a leading
NUL, two empty inputs and a detail with empty primary. The Rust probe
also checks an absent state. The two offline probes check pointer identity
on move and a distinct allocation on copy. [focused.txt](focused.txt)
contains the model and pre-existing packet checks. The eight mutations
change local instruction copies after the digest check.

No Cargo graph is inferred for this standalone probe. Rust object layout,
allocation failure, arithmetic overflow, unwind paths, nonempty trace
shutdown and indirect iterator calls are outside the comparison. No new
machine-code match, registry credit, whole-node behavior or progress gate
is claimed. Next question — which writer and trace record edges does the
live tracer reach when Close returns an error?
