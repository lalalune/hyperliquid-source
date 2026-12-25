# RE-007 #3916 · Snapshot row conversion on #115

Worker new23-risk-517, risk interface. Tested base
`989d665b6bf56d0d1cff0bdaa12b744fb720b766`, Linux x86-64,
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Non-UI, offline only. No capture execution.

## Change and scope

The sole previous unit, `src/node115-risk-spot-user-snapshot/src/main.rs`,
uses std only. Its get/clone/default branches and three tests stop at
the owned inner map. The new sibling `lib.rs` imports this unchanged reader,
connects snapshot to ordered row conversion, and implements the name and
quantity rules. No dependencies added. The old packet pins main.rs so
its hash and Cargo files are preserved. The three new tests cover a
wrapped deque and tree, empty input, order and class calls, both sides,
overflow, paired index zero, metadata bounds and unsigned rounding.

The catalogue credits risk with 500/522 raw bytes at 0x3bf5fc0.
Rechecking the registered object finds 22 differences, all within six
disp32 fields. The caller 0x296a390, consumer 0x2348510 and name helper
0x421b2e0 have no registered full windows on this base. The seed list is
empty. No new code-byte credit, placement claim or ownership change.
The coordinator can track the latter two as behavior candidates at the
risk/info interface. The shared decimal table was already identified by
RE-002-i3929-elf-decimal-tables.

## Static observations

* At 0x296a781 a GOT call writes the snapshot at rsp+0x340. The high-bit
  tag selects a tree iterator, otherwise two contiguous ranges describe
  16-byte deque entries. The caller writes tag 2 for the latter. It passes
  rsp+0x4b8 and a trailing context at +0x48 to 0x2348510 at 0x296a8a1.
* First and subsequent entries both use the two ranges or 0x2388170
  (registered BTreeMap iterator next). The first qword indexes context
  +0x20 with stride 0x158. Unsigned index >= length at +0x28 branches
  to unwrap failure, including after successful special naming. Both
  paths call 0x421b2e0 and 0x3c07600 before this check. The latter
  registered class lookup's return does not enter the output.
* 0x421b2e0 calls 0x3c087b0 (RE-007 risk-relocations-wave1).
  Tags 0/1 select saturating id times ten plus tag. The format bytes
  at 0x430b45 encode literal + and one argument with the registered
  u64 Display at 0x1689420. Other tags use USDC for index zero and
  clone the string at metadata +0x38/+0x40 otherwise, including length zero.
* Both conversion sites unpack the second qword as two unsigned halves
  with exponents supplied by 0x451210, subtract the two biases at
  0x450170 and sum. The byte at metadata +0x49 selects a binary64
  divisor at 0x7cab68. The 40-byte destination contains the string,
  index at +24 and quotient at +32. The compiled scale object's three
  PC32 references resolve to matching data (8 consumed bytes of the
  unpack constant, 16 bias bytes and 2048 table bytes). No code masks.
  The standalone scale code has different registers and scheduling.

## Replay and results

Run from the repository root with Python 3.12, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0. The verifier decodes actual FDEs,
checks internal direct jump destinations, selected instructions and
dynamic relocations, tests the library and builds an optimized Rust
object plus a temporary differential harness. Only reconstructed code runs.

```sh
export CARGO_BUILD_JOBS=2
p=research/work-items/RE-007-node115-new23-risk-517-proof
s=src/node115-risk-spot-user-snapshot
mkdir -p work
python3 "$p/verify.py" >work/517repeat
cmp "$p/offline.log" work/517repeat
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/517target --quiet
```

Two byte-identical replays. Six library tests passed, three reader
tests also passed in the binary target. Both maps × 256 decimal bytes ×
seven amounts yielded 3584 matching index/quantity bit pairs against
the static SIMD calculation. Changing the compiled ELF divisor 25 by
one low bit failed the pool comparison. The harness includes zero,
2^32−1, 2^32, 2^53+1, 2^63 and u64::MAX as well as one.

`make doctor` passed. `make verify` failed on the unrelated packet digest
for src/node115-frame-stream/src/lib.rs on this base. Earlier moving
main f9da05f51b failed on agent-erase-state/nonce.rs. An initial edit to
main.rs tripped its prior manifest and was fully reverted.
`python3 research/work-items/RE-007-i3916-risk-spot-user-snapshot/verify.py`
failed Location on this host. Rebuilding via its build() returned the
registered body SHA-256 4680058722554c7bf9e53a6b1e446c59d89c290435c4d30794983185f1d2d9b2
and map.rs 306:46, but a local rustup source prefix differs from the
capture's rustc commit prefix. No normalization or repair claimed.

## Inferences and limits

Token, pair, name and quantity are inferred roles. The two class calls
are supplied through a trait. The Rust tests exercise the existing reader
and row converter separately, without instantiating a native Spot context.
The optimized differential checks cover row indices and amounts only.
No claim for class internals, string allocator behavior, impossible or
invalid string states, unwind cleanup, outer reply serialization,
whole-function equality or acceptance gates.
