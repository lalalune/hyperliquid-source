# RE-009 / #3923 · Compact Exchange row 26

Storage and ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `915642e096846e6e41e6891b1e8e2e335051412e`.

The [named quantity comparison](../../RE-009-node115-rmp-exchange-quantity-subtrees/README.md)
established the valid tree for `hlp_start_of_day_account_value`. The [Rust projection](row.rs)
takes the materialized compact image directly. This isolates the raw tag width,
fresh allocations, omission and exact digest inputs without parsing a named map.
The integrated fragment returns 11 rows with a gap between 25 and 38. This
packet independently produces row 26 for the same input, leaving integration open.

## Reproduce

Run at repository root on Linux with GNU binutils, Python 3 and the locked
ABCI crate's Rust toolchain. The [static log](offline.log) and [comparison log](tests.log)
record versions. Only the locally compiled Rust harness and offline tools run.
The tests use the repository's hash-pinned
[Python BLAKE3 and tree encoder](../../RE-009-node115-hash-signature-tracker-root/reference.py).
No external Python packages are needed.

```sh
p=research/work-items/RE-009-node115-compact-exchange-root-fragment/additional-row
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work/row26
bash "$p/static.sh" > work/row26/offline.log
python3 -B "$p/replay.py" > work/row26/tests.log
diff -u "$p/offline.log" work/row26/offline.log
diff -u "$p/tests.log" work/row26/tests.log
cargo test --locked --offline --manifest-path src/node115-abci/Cargo.toml --target-dir work/row26 --test compact_exchange_fragment
```

## Evidence

All coordinates below are ELF VAs. Selected disassembly retains bytes and
operands, removing nearest-symbol annotations and folding whitespace.
No masks. The executable LOAD maps VA to file offset by subtracting 0x1000.
The read-only constants use identity mapping.

* At 0x54811ae the compact writer loads qwords at +0x10f8 and +0x1100.
  The 30 key bytes at 0x929779 are referenced at 0x56774e6. The writer
  compares the **full qword** to 1 at 0x5677509. On inequality the inline
  path stores MessagePack nil (0xc0) at 0x5677555.
* At 0x4e34f66 the capture stores the +0x10f8 pointer at stack +0x270.
  Relative to the +0x128 argument passed at 0x4e35317 this gives +0x148,
  pointer 41. The 0x588-byte allocation holds 59 cells of 24 bytes.
  0x4e35216 sets destination offset 26 × 24 to vacant (2^63+1).
  The job at 0x544267f pairs pointer 41 with 0x64a84a8 at stack +0x1b0,
  index (0x1b0 − 0x10)/16 = 26. The list at +0x598 relative to +0x3f8
  also selects 26. Descriptor relocations +0x20 and +0x18 resolve to
  constructor 0x4d3e540 and visitor 0x4d3f3a0.
* Both that constructor and 0x5106a40 request 48 bytes, set two vacant
  tags at offsets 0 and 24 and publish length 2. The outer visitor
  compares only the **low dword** to 1 at 0x4d3f3b3. Otherwise it selects
  child 1 directly with qword zero at 0x459348. The reduction loop at
  0x141a3c1 skips vacant child 0 but still increments the index at
  0x141a3b0. The marker stays at 26.1.
* Equality advances the input eight bytes and lazily constructs a quantity
  in child 0. Visitor 0x5106a90 sends the payload through 0x64df530 to
  0x14199b0, which appends eight unchanged bytes to the fresh buffer.
  Child 26.0.1 receives a pointer at +0x1108. Its constructor jumps via
  0x64df4f8 to 0x141a020 with initial count zero. Visitor 0x4d3f7f0
  tests only the destination and returns 4 for leaf tag 2^63. It never
  reads the next field. At 0x141a2bf zero count bypasses update and
  proceeds to finalization, giving BLAKE3 of empty input. Only after
  status 4 at 0x4d3f414 does the present path write the marker from
  0x459280 via 0x64df538, also resolved to 0x14199b0.

## Results and limits

The harness sends synthetic 0x42c8-byte images at height 41 through both
the base fragment and isolated projection. Python reads marker data from
the ELF. The complete single-row MessagePack bytes and their BLAKE3 hashes
match for 6/6 fixed cases and 384/384 single-bit changes across the tag,
amount and following word, starting from absent and present images.
The last two mismatches in tests.log are intentional. Widening the raw
test to 64 bits loses a present quantity for tag 0x100000001. Hashing
eight zero bytes for the empty leaf changes the digest for a valid amount.
Both compiled corruptions fail both comparisons. The existing compact
fragment suite passes 3/3. Python optimization is refused.

These are isolated row digests. The projection assumes successful fresh
dispatch and intact pointers. Image size is a harness constraint.
Noncanonical tag cases describe instruction behavior only. Producer
reachability, full scheduler and helper closure, allocation failure,
reused destinations, live checkpoint parity, compiled byte identity and
full root remain open. No gate change. Next trace the restore decoder's
stores at +0x10f8 to establish whether it initializes the upper tag bits
before choosing a validation rule for integration.
