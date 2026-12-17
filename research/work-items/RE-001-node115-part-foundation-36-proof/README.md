# RE-001 #3906 · Foundation worker 36 · In-place byte consumption

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT Rust in src/node115-gated-byte-consume/lib.rs. Base 1b157f6da57ee103d6ebe0dab58b7fa07f735f00.
The sole library unit uses core only. Cargo.lock has no other packages.

## Observations

Previously the crate's step took an integer pointer and a supplied byte and
returned a description of writes. The new consume advances a real borrowed
slice, preserves inactive fields of reused storage and returns its address.
Both paths use the same checked counter update. The first direct mode branch
and split_first experiment emitted 86 bytes, folding the limit load into the
comparison and scheduling the decrement earlier. Using an optional maximum
and reading the first byte before splitting gives 89/89 raw equal bytes for
the entire optimized consume symbol, zero body relocations and no masks.
The verifier compares fresh object bytes against the authenticated .text,
checks the PC-relative FDE fields in .eh_frame and walks all 28 instructions
from entry through four conditional branches to three returns. No calls.

At 0x232b1ca the increment is stored before unsigned JAE at 0x232b1d1.
Equality rejects after charging. Overflow jumps over the store. The new test
reuses one output across success, equality rejection, overflow, mode 0x101
bypass and charged exhaustion. It checks inactive values and slice position.
The verifier rejects changing JAE to JA and independently rejects replacing
jump-table slot zero with slot one in memory.

The original RE-001-node115-gated-byte-consume rel32 census left data
references open. The comparison here checks two RIP-relative address loads.
After the call at 0x2b6af16, tag 0x12 permits a dword selector at rsp+0x44.
Values 0 through 6 index signed offsets relative to 0x604ba4. All seven land
on decoded instruction boundaries in the enclosing FDE. Slot zero leads to
0x2b6af4a. This site and 0x2e37285 load 0x232b1b0 into RDX, pass R14 in
RSI and stack storage in RDI, call 0x232bd60 and compare the resulting tag
with 0x12. The receiving prologue has no explicit RDX read through its first
call at 0x232bd79. The scope ends there. This does not establish invocation
of the byte reader or exclude register forwarding.

## Interpretation and limits

The two sites are consistent with a specialized vector path, as suggested
for the second site in RE-005-node115-serialization-vec-u8-decode-narrowing.
The selector's domain and original types remain unknown. The comparison
assumes valid disjoint Rust references and initialized fields. It establishes
neither stable ABI nor the full result layout, other functions' identity,
all possible callers, whole-ELF identity or a gate. No captured code ran.
RE-005-node115-bincode-fork-cross-cgu-reloc-placements already registers
this range under serialization. Zero new bytes for registration. A remaining
question is which indirect paths actually invoke this particular copy.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, commands below. Eight tests passed in each profile.
- Proof of change: verify.py and offline.txt include the object hex, disassembly,
  FDEs, dispatch targets and both corrupt-input rejections.
- Runtime logs: offline.txt records static proof and Rust tests only.
- UI video: N/A
- Benchmarks: N/A
- On-device testing: N/A

From checkout root with work/ present, use the versions in offline.txt.

```sh
p=research/work-items/RE-001-node115-part-foundation-36-proof
s=src/node115-gated-byte-consume
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/cargo36"
make doctor
make verify
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" --check
cargo +1.95.0 clippy --manifest-path "$s/Cargo.toml" --locked --offline --all-targets -- -D warnings
python3 "$p/verify.py"
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --locked --offline -- --test-threads=1
cargo +1.95.0 test --manifest-path "$s/Cargo.toml" --locked --offline --release -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
