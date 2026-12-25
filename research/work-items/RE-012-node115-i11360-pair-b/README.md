# RE-012 · #11360 · Incoming port-4001 greeting reply at the dialer

Component `transport` with `serialization` and `node` callers. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial main `898dd468d26a28d03d3d8bd0a01dc2da3c948a75` advanced during this work to
`c4db87ea0eec8e557ab3191dcd55b63777366089`. The [offline log](validation.log)
checks that the codec, its local dependencies, interpreter and selected registry shards
agree across both. No remote PR query or submission was made.

**Question.** Can a state reply carrying three fixed records survive the timed
decoder, temporary copies and input release, and does the dialer get the same
diagnostics on a failed decode as the Rust reader?

The [live transcript](../RE-012-i11360-live-connection-wire/) covers A2 tag 3.
The [encoder replay](../RE-005-i3907-greeting-encode-emulation/) starts from valid
decoded values. [Nested variants](../RE-005-i3907-greeting-hash-variants-emulation/)
starts at the inner tag. The [caller trace](../RE-012-node115-gossip-outbound-candidates/live.py)
gives static leads. This increment interprets the enclosing caller and both
selected decoder call sites through the success and error handoffs, including
failure after the outer blob was allocated.

## Reproduce

From the repository root on Linux x86-64 with local Rust 1.95.0 and Python
3.14.10, run the following commands.

```sh
p=research/work-items/RE-012-node115-i11360-pair-b
sha256sum artifacts/node/115/hl-node
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[check.sh](check.sh) builds the locked local bincode-fork library in the dev
profile with one job, then compiles [probe.rs](probe.rs) using rustc edition
2024. Scratch stays under `work/i11360-pair-b/`. Only this Rust probe and
offline analysis tools run. The ELF is input data for `tools/x86_115.py`.
The default replay compares all four saved records byte for byte. Passing
`--record` to the script regenerates them. No network or captured execution.

## Evidence

Change types: non-ui

Test results: 119/119 synthetic inputs agreed with Rust, including 7 successes
and 112 errors. All 7 instruction controls were detected.

Proof of change: [vectors.tsv](vectors.tsv) binds every wire input by length
and SHA-256 to the decoder cursor, charge, result, allocator events, stop VA and
raw decoder output. [verify.py](verify.py) constructs the exact bytes. The final
column retains 160 success bytes or 40 error bytes, including synthetic pointers
and inactive bytes. Only active fields have semantic meaning.

Runtime logs: [validation.log](validation.log) and [results.json](results.json)
record checks, counts, 11 direct E8 xrefs, ten dynamic relocations and controls.
[native.tsv](native.tsv) groups the 1,198 visited instruction addresses into
contiguous byte runs. [fdes.tsv](fdes.tsv) gives the 16 containing .eh_frame
extents, file offsets and full body hashes. Coordinates are linked ELF VAs
with exclusive ends. Six named registrations were rechecked for target, bounds
and hash. A dash means outside this selection.

### Observed path

- Starting at `0x5a66b4c` inside `0x5a64aa0..0x5a69c05`, the byte at
  R13+0xc08 selects 1,000 or 4,000,000,000. The stores at `0x5a66bcd` and
  `0x5a66bd4` preserve the limit and flag for RCX and R8 at `0x5a66d32`.
  The call reaches `0x5860cd0`, then `0x5860d25 → 0x4e483d0`.
  Flag zero reaches `0x4e484a1`. Flag one with a scripted zero scheduler
  result reaches `0x4e48516`. Both call `0x5821aa0`. 32 and 59 cases use
  the respective unchanged limits. Another 28 state cases override only
  the decoder limit at `0x5a66d03` after checking the frame limit.
- Tag 0 reads a length, blob, u64 and nested tag. `0x5821dd9 → 0x582b520`
  and `0x582b576 → 0x4e05c10` select the fixed triple for nested tag 2.
  Calls at `0x4e05c56, 0x4e05ca0 and 0x4e05ce5` reach `0x5968840` three times. Each record
  reads two varints then 2,048 bytes. The native stride is 0x810 with
  words at +0x800 and +0x808. The outer result contains capacity, pointer
  and length at +0/+8/+16, 2^63+3 at +24, the 6,192-byte box pointer at
  +32 and the preceding u64 at +152. For tag 1, the three wire words
  appear at +24/+8/+16 with 2^63 at +0.
- `0x5821d0b` stores the consumed count at +160. The selector carries
  presence and count at +160/+168. `0x5860d90` returns only 160 bytes.
  On success the caller saves the first two words separately, copies
  144 bytes at `0x5a66dae`, releases the frame at `0x5a66dc1`, and
  reassembles the object by `0x5a678a1`. The harness overwrites released
  memory and checks all blob and record bytes after this sequence.
- On error 2^63+5 at +0 leads to a 32-byte diagnostic at RSP+0x120,
  checked before the call at `0x5a66d82`. All 64 failures after blob
  allocation released it through `0x5821e51`. Frame cleanup beyond the
  error stop is outside this observation.

### Boundary results

The fixed input consumes 6,439 bytes and charges 6,467, also with three
trailing bytes. A limit of 6,466 leaves the cursor at 4,391 with a limit
error. Removing one final byte instead gives short-by-one at the same cursor
and charge. On the small path a declared 988-byte blob with one available
byte gives invalid length at charge 1,000. Declaring 989 gives limit first.

With marker 0xfe at offset 255 and eight bytes including the marker left,
the forwarded integer diagnostic has expected/found 3/4 and cursor 256.
With nine bytes it has 2/4 and cursor 255. The split at `0x582127d` selects
the short reader or fast path. At record offset 265 the same test gives
5/4 in both cases while the cursor still changes.

## Implementation and comparison

Names such as state request, blob and fixed triple follow the prior packets
and [AbciStreamGreeting](../../../src/bincode-fork/src/abci.rs). The Rust
probe checks value fields, remaining length, bytes charged and active errors.
It transmits the complete fixed data for comparison before hashing it for
the TSV. Rust allocator behavior and ABI equivalence are unmeasured.
Controls change an in-memory byte of the frame limit, selector branch,
consumed store, timed and caller copy widths, scalar store and nested-error
release branch. An initial control precheck rejected 0x5821ce8, the SIB
byte. The displacement begins at 0x5821ce9 and this corrected control
causes the required Rust mismatch. No target bytes on disk change.

## Results and limitations

The frame call at 0x5a66c2e supplies an already decoded synthetic frame.
The scheduler query 0x5a9cac0 leaves the two initialized flags clear,
the cache flag is set to zero, and clock reads, allocation, release and
memcpy are scripted. The elapsed helper and codec instructions are
interpreted. No actual scheduler, TLS, unwinding, allocation failure,
peer acceptance or later state installation is established. No compiled
comparison, masks, registry change, gate or whole-node identity credit.
Repository-wide checks belong to the coordinator.

Next trace the successful object from 0x5a678a1 into the state-specific
consumer and check which fields survive its mode check.
