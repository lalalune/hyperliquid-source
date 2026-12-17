# RE-012 #3927 · Inclusive peer index and word consumption

Component node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 3b6def2d8923f9256cd5dfb048ff40daaa346760.
Independent MIT Rust src/node115-peer-queue/{lib,sampler}.rs with existing lock.

## Evidence

Change types: non-ui

Proof of change: The queue shuffle previously required supplied indices.
Sampler::sample now supplies them from a block and refill callback, tested
in draw_with. Replay covers the full 652-byte target FDE
[0x2933eb0,0x293413c) called at 0x2cc4972. Code file offsets are VA minus
4096. No target code ran. No new byte registration or gate requested.

* At 0x2933ebb the first two range words yield hi minus lo. Borrow leads
  to the 25-byte diagnostic at VA/file offset 0x5ffe2d. INC overflow to
  zero bypasses scaling and returns a full pair. The caller supplies
  fresh ranges with lower bound zero. Exhausted Rust ranges excluded.
* BSR then NOT and a six-bit shift count give leading zeros of nonzero
  width. DEC makes the limit inclusive. At 0x2933f44 unsigned MUL
  produces RDX:RAX. JAE accepts low half <= limit, returning high half
  plus lo at 0x2934034. Rejection consumes both words even for powers
  of two. This distinction affects subsequent draws.
* Cursor at +0x110 indexes 64 little-endian u32s at +0x10. Below 63
  a qword load advances two. At 63 the last dword at +0x10c survives
  as low half, the refill's first dword shifts left 32 and cursor becomes
  one. An exhausted block refills and ends at two. Similar branches at
  0x293404a handle full width. This source models successful refills
  with valid cursors 0..=64. It excludes the generator, TLS, reseed
  policy, native panic ABI and unwind.
* All nine call sites resolve via ELF relative relocations. Four each
  reach 0x5bba800 and 0x5bb9850, one reaches 0x1680e60. Their FDEs
  and digests are recorded. No helper body equivalence implied.

Test results: 15 tests in each profile. The independent integer model
doubles width up to the last multiple by a power of two below 2^64,
then uses divmod to derive quotient and remainder. Across 190 widths,
six cursors and eight inputs each, all 9,120 output/cursor/refill
triples agree. A strict comparison changes 12 cases and reversed word
order changes 6,060. Eight static operand mutations rejected. This is
a static interpretation checked against source, without native runtime
differential or compiled code equality.

Runtime logs: [offline.log](offline.log) records versions, bytes, calls,
source hash and mismatches. [test.log](test.log) omits elapsed times.
The probe adds a private-state observer to a temporary Rust source in work/.

## Reproduce

At repository root at this revision with offline Cargo dependencies:

```sh
p=research/work-items/RE-012-node115-peer-response-queue/sampler
python3 -B "$p/check.py" | diff - "$p/offline.log"
bash "$p/../draw/test.sh" | diff - "$p/test.log"
cargo clippy --offline --locked --all-targets --manifest-path src/node115-peer-queue/Cargo.toml -- -D warnings
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next trace the empty queue branch through replacement from state+0xe8
and establish how the caller handles empty replacement input.
