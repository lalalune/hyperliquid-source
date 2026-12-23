# RE-004 #3913 · Fee search child construction

Linux AMD64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested parent f9da05f51bbdb6ffc24375b003743eac78660f8a (base).
Resumed the unfinished split model from d032b0fd2b33daa7382533c73e57dfc624779fd9.
The assigned crate had no intervening upstream changes.

## Change and scope

The [selection packet](../RE-004-node115-fee-failure-selection/) leaves
child construction open. The [dispatch packet](../RE-004-i3913-fees-ownership-split-tls/)
identifies the two flag values. In src/node115-fee-failure-selection,
lib.rs now exports partition.rs, which applies the existing prune_range
before deciding serial versus split and building both recursive inputs.
The two new tests exercise publish and select with a shared pivot, equality,
an improved bound, minimum length, odd spans and budget refresh. The existing
classify_and_publish and accumulate use the local node115-fee-point-classifier
dependency. Partitioning precedes classification and adds no dependency.

## Observations in ELF virtual addresses

The empty seed list supplies no boundary. The indexed adapter at 0x3ebfdb0
has actual FDE 0xe6d294 ending at 0x3ec0251. The verifier parses five
.eh_frame records and checks all decoded jumps land at instruction starts
in their own body. raw.log contains the selected disassembly and xrefs.

* The unsigned shared-bound check at 0x3ebfdd6 precedes the shift at
  0x3ebfe0e. Only half-count >= R8 reaches 0x3ebffa2. DL zero takes
  0x3ebffc8, where RCX zero returns to the serial path at 0x3ebfe1a
  (point call at 0x3ebfefa). Otherwise RCX halves, even from one.
* DL nonzero calls 0x5bbd780 for the TLS cell at FS base minus 0x488.
  The nonnull worker supplies +0x110, otherwise the indirect call through
  0x64e4e70 resolves by RELATIVE to 0x5bbc210. After dereference, +0x208
  supplies the unsigned floor for halved RCX via CMOVBE at 0x3ebfff2.
* 0x3ec0004..0x3ec0044 checks half-count against saturating end minus
  start, computes low + ((high - low) >> 1) with borrow/carry guards,
  and adds half-count to the index start. At dispatch (0x3ec0157)
  RSI points to RSP+0x98. The following offsets are relative to that RSI.

| Fields | Right | Left |
|---|---|---|
| Index start, end | +0, +8 = cut, end | +0x68, +0x70 = start, cut |
| Count references | +0x10, +0x18 = &count, &half | +0x78 = &half |
| Budget and adjacent minimum pointer | +0x20 = RSP+0x40 | +0x80 = RSP+0x40 |
| Shared pointer, low, high, direction | +0x48..+0x60 = shared, pivot, high, mode | +0xa8..+0xc0 = shared, low, pivot, mode |

The fast TLS path in 0x3b91980 passes RSI to 0x3b88a60. The latter
loads the left fields through R12 and calls 0x3ebfdb0 at 0x3b88c82
with EDX zero. It copies the first 0x68 bytes to RSP+0x68 and pairs
0x371fb10 with RSP+0x48 at 0x3b88b86. That callback reads the right
references at +0x30 and +0x38, subtracts half from count, reloads the
budget and minimum through +0x40 and calls the adapter at 0x371fbb8
with EDX one. This accounts for the extra right index on odd counts
and the shared midpoint even when the two search endpoints coincide.

The base byte catalogue has no adapter overlap. Recomparison of
[registered job objects](../RE-004-fees-scale-jobs/) finds 115/1328 and
67/670 raw differences, all inside the recorded relocation fields.
Each E8 has three different bytes. Both PLT32 records name the same
symbol, and both decoded destinations independently equal the adapter.
No relocation patching, masking or new registerable byte window.

## Inferences and limits

Budget, migration, minimum and inclusive search coordinates are role
interpretations. Assume ordered u64 endpoints, count equal to half-open
index length, minimum positive, Boolean mode, live shared state and normal
helper returns. Some synthetic extremes need not occur in fee validation.
The caller supplies capacity for the flagged path. No TLS implementation,
panic equivalence, scheduling, serial loop, allocation, global winner or
atomic ordering proof. Next check the scheduler's alternate inline right
path against the same capture. The 187-byte optimized Rust method has
zero text relocations and calls. It implements a smaller logical contract
than the 1185-byte FDE. No binary identity, subsystem or gate claim.

## Replay from repository root

```sh
p=research/work-items/RE-004-node115-part-fees-05-proof
python3 "$p/verify.py" > work/f5check
cmp "$p/raw.log" work/f5check
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fmt --manifest-path src/node115-fee-failure-selection/Cargo.toml -- --check
```

verify.py records versions and the full method hex, runs locked offline
Cargo tests with two jobs in debug and release (7 each), builds the
release object and links probe.rs against the actual rlib. Its 12,240
cases compare every output field against hand-derived static equations
using wide sums and doubled thresholds. Counts are 3,600 pruned, 5,448
serial and 3,192 split. Three corrupted instruction inputs change the
minimum branch, capacity selection and right low store. All are rejected.
Only independent Rust ran. The static comparison cannot prove target
runtime behavior.

`make doctor` passed. `make verify` passed artifact and import checks,
then failed in verify_packets.py on unchanged src/node115-agent-erase-state/nonce.rs
(expected 8bfe6ad9… in RE-001-node115-agent-erase-source/nonce-admission,
actual fcc580f1…). No unrelated repairs. Full suite and GitHub PR checks
remain with integration under the offline assignment.
