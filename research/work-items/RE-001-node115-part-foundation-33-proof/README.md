# RE-001 #3906 CPU quota v1 input admission on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation worker 33. Tested parent a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277. The single Rust unit in
`src/node115-cpu-quota` uses std alone (no external Cargo dependencies).
Its four existing projections started at parsed numeric input, publication,
logical count and cache selection. Which supplied v1 strings reach rounding?
This adds v1_parameter and v1_quota_stage, with no file access.

## Observations

All addresses are linked VAs. The replay checks PC-relative signed 32-bit
FDE starts, ranges and CIE back pointers in .eh_frame, decodes the full
three ranges with Capstone x86-64 Intel detail and checks immediate jump
destinations against instruction boundaries. See offline.log for the ranges,
instruction counts, selected bytes and edges. No inference of reachability
from linear decoding alone.

* At 0x5ba9185 and 0x5ba91ac RIP-relative references with lengths 16 and
  17 select cpu.cfs_quota_us and cpu.cfs_period_us. Calls at 0x5ba9197 and
  0x5ba91be reach 0x5ba9f00. Both require RAX=1. The first RDX is saved in
  R12 at 0x5ba91a9. Zero second RDX branches away at 0x5ba91d0.
* After the read helper, 0x5ba9f3d calls 0x5baa6f0. Its forward and reverse
  scans test unsigned (scalar - 9) < 5, space, U+1680 and U+3000.
  The two loads at 0x5baa701 and 0x5baa859 share RELATIVE slot 0x64dfc30
  targeting 0x479266. Bit 0 selects non-ASCII page-zero whitespace and
  bit 1 selects page 0x20. The verifier reads all 256 table entries.
* Empty and lone signs exit with R15 zero. Only 0x2b skips one byte at
  0x5ba9f8c. After this skip, lengths below 17 use the loop at 0x5ba9fd0
  (unsigned digit minus 48 at most 9, two LEAs for 10x plus digit).
  Longer inputs check unsigned MUL overflow at 0x5baa018 and addition
  carry via SETB at 0x5baa02c, tested at 0x5baa03b. Success sets R15 to
  one. Return moves R15 and R12 into RAX and RDX, respectively.

## Inference and limits

For valid UTF-8 supplied after successful reads this supports trimming
both ends and parsing unsigned decimal with optional plus. Leading zeroes
can exceed 20 characters. Negative quota including -1 fails admission.
Zero quota reaches rounding, zero period does not. The independent Python
oracle uses the extracted character set, ASCII grammar, arbitrary precision
and the existing RE-002-cpu-quota-115/CONTRACT.md binary64 relation.
The Rust probe checks both ends for each scalar and compares both parsed
values and rounded output. This is a static interpretation checked against
compiled Rust, without executing the capture. It assumes ordinary binary64
rounding. No invalid UTF-8, filesystem, cleanup, v2, Once or ABI proof.
Next trace the v2 two-field split before 0x5ba97f0.

No new registerable window or gate. The catalogue already lists
node115-thinlto-5ba9f00 (377/381 raw equal, four relocation differences)
and node115-revm-w18-5baa6f0 (663/663). No new compiler identity claim.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and Rust 1.95.0.
Five original tests passed, seven now pass. Replay from repository root
using the parent SHA below for the baseline.

```sh
p=research/work-items/RE-001-node115-part-foundation-33-proof
make doctor
make verify
mkdir -p work/cpu33-before
git show a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277:src/node115-cpu-quota/src/lib.rs >work/cpu33-before/lib.rs
rustc +1.95.0 --edition=2024 --test work/cpu33-before/lib.rs -o work/cpu33-before/tests
work/cpu33-before/tests
cargo +1.95.0 test --locked --offline -j 2 --manifest-path src/node115-cpu-quota/Cargo.toml --target-dir work/cpu33
python3 "$p/verify.py" >work/cpu33-replay.log
cmp "$p/offline.log" work/cpu33-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 3,400 distinct pairs, 2,639 admitted, 761 rejected,
zero differences. Both ends agree on 25 spaces across 1,112,064 scalars.
Inverting JA to JBE in a helper copy preserves its destination but fails
the instruction check at 0x5ba9fda after digest validation.

Runtime logs: before.log, tests.log and offline.log. Offline checks only.
Full suite and integration left to reviewer.
