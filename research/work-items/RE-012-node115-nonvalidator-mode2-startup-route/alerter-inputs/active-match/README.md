# RE-012 #3927 — What supplies the active match at 0x5a381d7?

Node-runtime, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reviewed on e8c6ae4c338823717e1cb6c44a7f746dba118c53. The separate
cca46046d0016cfa0e5588d933afe3a65e56e4cd covers the deadline arithmetic.
This packet identifies its caller inputs. Only trace.py and its offline
evidence change. All addresses are ELF VAs.

## Evidence

The staging-request sibling traces the startup descriptor through
0x64b87f8 to 0x5a35f50. On the monitor path, 0x5a3663c saves record
+8 (TimeLockInput.active) at rsp+0x30. Kind +17 selects the 24 or 31
bytes at 0x93ae2a or 0x93ae42. On the zero RBX edge at 0x5a36990
that pair reaches the read at 0x5a36ff9. On success the byte pointer
and length reach 0x5a373c8. Rate 136, delimiter 1 and the two relative
slots identify Keccak-256 using the prior evm-keccak-ripemd-hash-115
helper analysis. The 32 output bytes move from rsp+0x80 to rsp+0x58.
The next call at 0x5a3748b samples clock_gettime(0, ...) before the
scan. The later comparison uses rsp+0x434, R13D and rsp+0x430 for
date, seconds and nanos. Clock conversion internals remain outside scope.

0x5a38194 uses the filename collector from RE-001-node115-time-lock-files.
The loop at 0x5a37a7d skips indices strictly below active (unsigned JB).
Eligible indices feed the same kind's directory and 0x439f00 format
(directory/index.json). The loader at 0x50dcaa0 distinguishes rmp at
0x50dcbd0. Follow the other branch via 0x50dccae and 0x5258ae9 into
the JSON object arm at 0x526b8a0. The key-length table at 0x9200f4
and key comparisons identify the following result layout.

| Object key | Dispatch VA | Result offset | Monitor stack |
| --- | --- | --- | --- |
| seen_time | 0x526bb6f | +0x20, 12 bytes | +0x180 |
| binary_hash | 0x526bc67 | +0, 32 bytes | +0x160 |
| socially_verified | 0x526bce8 | +0x2c | +0x18c |
| quorum_verified | 0x526bbe7 | +0x2d | +0x18d |

Both flags start at 2. Calls to 0x525f900 feed R13B for quorum
(0x526be23) and stack +0xf for social (0x526bf38). Missing social
branches at 0x526c034 to an error even with quorum true. Missing
quorum becomes false through AND 1 at 0x526c03a. Successful stores
at 0x526bffd and 0x526c000 survive the overlapping copy ending at
+0x2c and separate AL store at 0x50dcd08. Returned tag 2 takes the
diagnostic path at 0x5a37b43. A hash mismatch advances the loop.
The full match preserves AL from 0x5a37b3b through both SIMD compares.

Thus quorum true takes the saved-index path with EBP zero to 0x5a3832a.
Otherwise 0x5a38235 takes social and seen_time from this same record.
This establishes a monitor-side decision boundary. Startup alone lacks
the file contents, timestamp and flags. No claim covers helper side
effects, exact JSON timestamp or hash syntax, sequence decoding, later
publication, runtime wiring, native equivalence or progress gates.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 4.0.2, GNU readelf 2.42.
After make doctor verify and make index fde-index, run from repo root.
static.log exports selected instructions from five unwind ranges without
masks. checks.log compares the previous staging trace endpoint with this
projection, including nine flag cases and all 32 single-byte mismatches.
The four edits below corrupt only scratch Python interpretations. Each
must fail. No captured code or file requests run.

```bash
mkdir -p work/lock7
set -e
p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/alerter-inputs/active-match
python3 -B "$p/../staging-request/trace.py" >work/lock7/staging15
echo 'Before: staging-request'
tail -2 work/lock7/staging15
echo 'After: active-match'
python3 -B "$p/trace.py" >work/lock7/trace15
diff "$p/static.log" work/lock7/trace15
tail -5 work/lock7/trace15
readelf -rW artifacts/node/115/hl-node | grep '^0*64e1248 '
for edit in 's/mode = operand(0x5A37B3B/mode = operand(0x5A38235/' 's/quorum \& operand(0x526C03A)/quorum | operand(0x526C03A)/' 's/lanes\[j\] and lanes/lanes[j] or lanes/' 's/index < active/index <= active/'; do
  echo "$edit"
  sed "$edit" "$p/trace.py" >work/lock7/mutant15.py
  if python3 -B work/lock7/mutant15.py >work/lock7/mutation15 2>&1; then exit 1; fi
  tail -1 work/lock7/mutation15 |grep '^ValueError:'
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
