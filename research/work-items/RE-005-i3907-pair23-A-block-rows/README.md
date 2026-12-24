# RE-005 #3907 · Two block row writers in node #115

Component `serialization`. Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `979e2fa219541d989738686f494d3d5c00d0d557`. The earlier
[wrapper](../RE-005-node115-serialization-encode-to-vec/README.md) and
[row](../RE-005-node115-serialization-block-record-writers/README.md)
comparisons establish compiler shapes with stand-in children.
[The earlier tag 2 experiment](../RE-005-node115-i3907-a/README.md)
used a packet-local row and intercepted the first growth request.
The question here is whether the library can compose both concrete row
formats and preserve writes across repeated reallocations, refused
allocations and checked size overflow.

## Observations

ELF virtual addresses, ends exclusive. [The static replay](verify.py)
checks the authenticated ELF, FDE ranges, branch operands and GOT slots.
[The output](offline.log) includes each selected body digest, direct call
bytes, four caller instructions and the 29 additional interpreted helper
starts. Its direct call listing includes arms outside the fixtures.

| Entry | Sizing | Writing | Input |
| --- | --- | --- | --- |
| `0x5823bc0` | `0x5b57470` | `0x5b571f0` | optional vector, stride 400 |
| `0x58230c0` | `0x542cfc0` | `0x542cc40` | spilled reference, tag 2 |
| tag 2 children | `0x4fb6130` | `0x4fb5fb0` | pointer and count, stride 432 |

* In `0x4e49b80` both `0x4e49c13` and `0x4e49cb5` call the first
  entry. NEG overflow at `0x5823bea` selects the absent case for
  `1 << 63` at input +0. It allocates one byte and writes 00. The
  present arm counts and writes 01 before the vector. An empty present
  vector writes 0100. At `0x5b57233` the stride multiplier is 0x190.
  The vector loads at +0x180/+0x188 give the blob pointer and count.
  Each eight-byte slot leads to the source at +0x18 and length at +0x20.
  The call at `0x5b573c0` emits that length before the capacity check
  and bulk copy through slot `0x64df508`.
* In `0x4e452c0` both `0x4e45353` and `0x4e453f5` call the second
  entry. Its tag 2 case encodes the number and a fixed 32-byte field
  before the row count. The loop uses stride 0x1b0. Both passes emit a
  32-byte field from each row at +0x190 first. The list at +0x178
  uses 40-byte elements, with a 32-byte ID before each shared payload.
* Both size loops call `0x58292c0`. Both writers pass the words at
  +0x130 and recovery octet at +0x170 to `0x59681d0`, then the row
  base to `0x5967060`. Neither writes a commit-proof marker between
  the header and the list. `0x5b57581` checks carry when counting a
  blob after counting its length.

## Implementation and comparison

[block_rows.rs](../../../src/bincode-fork/src/block_rows.rs) supplies
`Option<Vec<BlobRow>>` through the existing generic implementations and
uses `EnvelopeRows` to specialize `Envelope12::V2` for `AttachmentRow`.
Those are inferred wire projections. The Arc headers, native Rust layout
and application names remain unclaimed. Only standard configuration was
tested. Inputs include zero through three rows, empty payloads, a shared
payload referenced twice, a quorum parent, timeout parents with and
without an extra quorum, compact integer boundaries and empty vote lists.

[The test](../../../src/bincode-fork/tests/block_rows_115.rs) reads
[114 vectors](vectors.tsv). Each is derived twice with different fill
bytes via `tools/x86_115.py` and the MIT fixture builder in
[wire encoders](../RE-005-i3907-wire-encoders-emulation-115/verify.py).
Only Python interprets the target bytes. Allocation, reallocation, fatal
allocation handling, checked-add panic and memcpy are modeled boundaries.
Each mutation is in memory. The captured binary is never invoked.

| Mode | Success | Refusal or overflow | Compared state |
| --- | ---: | ---: | --- |
| wrap | 13 | 6 | Exact initial request, output capacity, length and bytes, or refusal before writing |
| grow | 4 | 27 | Every growth request and each prefix before a refused request, including prefill a0a1 |
| size | 2 | 62 | Initial and final counter on exact fit or the first overflowing addition |

For direct size and growth checks the blob writer receives the inner
vector alone, while the envelope writer receives the spilled reference.
In size rows the capacity and length columns hold the before and after
counters. The target stops at the overflow handler for
`enc/write.rs:78:9` or the allocation handler with alignment 1 and the
requested size. The opt-in writer test checks overflow panic and isolates
allocation aborts in child Rust test processes. Default writers expose
growth and size failures as inspectable errors. Initial refusal aborts
in both modes. The allocator harness permits a refusal only when the
expected prefix and allocation history agree.

Changing the option presence octet or advancing the recovery pointer by
one byte changes output at offsets 0 and 38. In an isolated copy, replacing
`e.write_bytes(&self.fixed)?;` with
`for b in self.fixed { e.write_u8(b)?; }` leaves successful bytes unchanged
but fails the second growth refusal at 31 free bytes. The native writer
commits 45 bytes before requesting 132 with capacity 66. A byte loop can
fill the remaining 21 bytes, so the harness detects a different prefix
and declines to inject the refusal. Restoring the fixed write passes.

## Evidence

Change types: non-ui

Test results: [Rust output](rust.log) records the host tests on
aarch64-apple-darwin and two independent release cross-builds using
rustc 1.95.0 (59807616e), the existing locked path dependencies and
`node115-writers`. The two Linux rlibs built in the same source directory
were byte-identical. Their archive hash can depend on the checkout path.

Proof of change: the baseline has no concrete library row for either
entry. The integrated rows match all 114 vectors in both writer modes.
The prior tag 2 experiment stopped at the first refusal. These vectors
also cover successful growth before later refusals and the sizing pass
for both shapes. No normalization or machine-code comparison of the new
Rust monomorphizations is claimed.

Runtime logs: [Static inspection](offline.log) and [host tests](rust.log)
include negative controls. The shared baseline doctor and verification
passed. Repository-wide post-integration checks remain separate.

## Reproduce

From the integrated repository root, with Python 3.12.14, Capstone 5.0.7,
Rust 1.95.0 and the Linux x86-64 standard library. The two caller ranges
use Capstone because the shared interpreter cannot decode the segment
override at `0x4e49bce`. No interpreter changes are needed.

```sh
p=research/work-items/RE-005-i3907-pair23-A-block-rows
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
mkdir -p work/i3907-block-rows
python3 -B "$p/verify.py" > work/i3907-block-rows/check.log
diff -u "$p/offline.log" work/i3907-block-rows/check.log
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$PWD/work/i3907-block-rows/host"
m=src/bincode-fork/Cargo.toml
ulimit -c 0
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test block_rows_115
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test block_rows_115 --release --features node115-writers
for i in 1 2; do
  cargo +1.95.0 build --offline --locked --manifest-path "$m" --release --features node115-writers \
    --target x86_64-unknown-linux-gnu --target-dir "work/i3907-block-rows/linux$i"
done
r=x86_64-unknown-linux-gnu/release/libbincode_fork.rlib
cmp "work/i3907-block-rows/linux1/$r" "work/i3907-block-rows/linux2/$r"
```

## Remaining scope

No gate or registered byte count changes. The eight selected extents
span 4,165 bytes of existing comparisons. These behavior checks leave
other envelope arms, nonempty vote maps on this path, receiver budgeting,
allocation internals, unwind cleanup, transitive data and component-wide
identity open. The next question is whether nonempty ring and tree vote
maps in both timeout alternatives preserve the same allocation boundaries.
