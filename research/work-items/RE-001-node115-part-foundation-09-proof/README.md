# RE-001 #3906 — foundation UTF-8 aligned scan and lead dispatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `62fe650d5511418f728c99268d5384e4e148f543`. Independent MIT Rust
and analysis. Only new Rust runs. No network or captured execution.

## Evidence

Change types: non-ui

Proof of change: The RE-012-utf8-admission-115 scalar library checks one
ASCII byte per iteration and selects widths with ranges. The new
`src/node115-utf8-admission/src/dispatch.rs` reconstructs the aligned
pair loop and generates the complete width table from ranges. The locked
crate has no dependencies. Its no_std library handles continuation bounds
and errors. The std hex adapter in src/probe.rs includes that library
directly and is outside this comparison. Cargo loads the new unit through
tests/dispatch.rs. An initial integrated draft (512 bytes vs 503) failed
make verify because the RE-012 manifest pins src/lib.rs. Restored that
file exactly. The production API and original three vector tests are unchanged.

Test results: Six tests pass per profile. The three new tests cover 16,640
position/length/alignment cases (eight starting residues, lengths 1..64,
positions 1..length including clean EOF), 128 lone high leads and 472
post-C2 positions with F4 maximum, malformed and truncated variants.
The scan reports the lead, while the scalar validator checks continuations.

Runtime logs: [offline.log](offline.log) retains tool versions, hashes,
selected target instructions, full Rust instruction stream excluding NOPs,
and two negative controls. The final FAILED line is the expected mutant
test. [tests.log](tests.log) retains normal Cargo test rows.

## Static observations and comparison

All coordinates are ELF VAs. The seed catalogue is empty. The unwind
index agrees with decoded .eh_frame ranges 0x15689d0..0x1568b1b (331
bytes) and 0x16815e0..0x16817d7 (503 bytes). The verifier partitions
both and checks local jump destinations. At 0x1568a62..0x1568a81 the
tag-9 path calls via 0x64dfca8, whose unique RELATIVE relocation names
the validator, then tests the low output byte. This is one caller.
The validator makes no calls. The already catalogued std-float-link
503/503 match supplies no additional text credit here.

At 0x16815fe the rounded-up pointer minus the base gives the first
aligned offset. Testing the low three bits of that offset minus the
cursor is equivalent to checking the current address modulo eight.
At 0x1681654 the cursor must be below saturating length minus 15,
exactly the availability of a complete 16-byte chunk. The two qwords
at +8 and +0 are ORed and tested against 0x8080808080808080.
Zero branches back to advance by 16. A mixed pair resumes scalar
scanning at the same cursor, returning to dispatch on the first sign bit.
The independent 192-byte first_lead object rounds the remaining count
down to complete chunks and branches on nonzero to +0x82 instead.
The loop predicates agree by inspection. Code bytes, ABI and exits differ.

0x168160b resolves to 0x46ebe7, indexed at 0x1681690. The object's
sole text relocation PC32 at +0xac refers to the generated WIDTHS data.
Raw comparison matches 256/256 bytes without masks. Changing F5 to
width 4 fails comparison. Clearing the low mask byte in a temporary
source copy skips lane 8 in the second qword and fails the real test.
No new registerable FDE, full caller proof, benchmark, gate or whole-node
claim. Next question is whether the pinned library can adopt the scan
under a coordinated packet revision while preserving all error outputs.

## Reproduce from repository root

Use Linux AMD64 with rustc 1.95.0, Python 3.12, Capstone 5.0.7 and
pyelftools 0.32. The verifier runs two rustc -O object builds in work/
with edition 2021 and a locked two-job offline mutant build.

```sh
p=research/work-items/RE-001-node115-part-foundation-09-proof
s=src/node115-utf8-admission
mkdir -p work/f09
make doctor
make verify
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/f09/target -- --test-threads=1
cargo +1.95.0 test --offline --locked -j2 --release --manifest-path "$s/Cargo.toml" --target-dir work/f09/target -- --test-threads=1
python3 -B "$p/verify.py" >work/f09/replay
cmp work/f09/replay "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
