# RE-012 #3911 prepared-write exit on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base b63d78672951b554b8b8351e228a617755ccd626 plus this change.
New MIT Rust and analysis. Original artifact rights unchanged.

## Question and observations

Can a pending prepared write reach cleanup? The prior RE-012-write-progress-115
kernel ends before the poll. RE-012-poll-tls-gate-115 covers its wrapper.
The dependency-free no_std library keeps charge, advance and the six-word
validation probe intact. The exit companion crate’s write_exit adds the caller's decision.

The sender FDE at 0x1186074 describes [0x2b7a290,0x2b7b523). offline.log
includes the contiguous 372-byte context [0x2b7afc0,0x2b7b134), ELF VAs.
The verifier checks the raw FDE, CIE encoding, full decode boundaries,
selected edges and unique RELATIVE slots. No byte normalization.

* The 0x2b7afda call to 0x5cdfc90 returning status 2 selects inner 3
  and R12D=1 at 0x2b7b032. Empty input and normal return from the
  0x2b7b042 transform take inner 1 and R12D=0. Progress looping and
  subtraction borrow bypass this join on the current step.
* At 0x2b7b065 the low byte of twice R12 plus one goes to +0x240.
  Only flag 1 calls through 0x64e1358 to 0x5ce94c0. Nonzero AL leads
  to three stores of 3 through stack slots +0x58, +0x50 and +0x70,
  then 0x2b7a6f0. Zero AL joins flag 0 at 0x2b7b0f2 with tag 3
  already stored. No assertion that arbitrary high bits occur in practice.
* A nonzero byte at +0x168 selects LOCK DEC at 0x2b7b105, zero selects
  0x2b7b116. Both use the qword pointed to by +0x170. Only a resulting
  zero calls the respective 0x5ce8da0 or 0x5ce86d0. Both paths call
  0x2abc7e0 on +0x178. R12B bit 0 then selects 0x2b7b134 if set,
  0x2b7b18d otherwise.

Release, variant, suspend and continuation names are inferred. The count
models the single observed decrement including synthetic old zero. Assume
normal ABI returns and valid noninterfering storage. No actual atomicity,
ownership proof, helper internals, unwind, scheduler, socket activity or
subsequent continuation is implemented. No identity or gate credit.

The first in-place lib.rs extension failed make verify because the original
RE-012-write-progress-115 manifest pins that library. The final no_std
companion uses a path dependency on the unmodified library and requires
explicit import. No prior evidence or pinned files changed.

## Evidence

Change types: non-ui

Test results: Seven release tests passed including two new integration cases.
Run from repository root with Python 3, Capstone, pyelftools and Rust 1.95.0.

```sh
p=research/work-items/RE-012-node115-part-transport-18-proof
make doctor
make verify
CARGO_TARGET_DIR=work/18cargo cargo +1.95.0 test --offline --locked --release -j2 --manifest-path src/node115-write-progress/Cargo.toml
CARGO_TARGET_DIR=work/18cargo cargo +1.95.0 test --offline --locked --release -j2 --manifest-path src/node115-write-progress/exit/Cargo.toml
python3 "$p/verify.py" > work/18replay
cmp "$p/offline.log" work/18replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The separate Rust probe links the actual optimized library.
The static oracle uses manually classified prior exits and decoded branch
destinations for six input triples times six poll results, four variants
and four counts. All 576 agree. Reversing JE in a local instruction copy
changes 96 rows. Compiling a full-word poll test changes 16. The finite
oracle is a manual lowering, with no target execution or general emulation.

Runtime logs: offline.log retains disassembly, tool versions, comparison and
negative witness. tests.log retains the Cargo test lines.
