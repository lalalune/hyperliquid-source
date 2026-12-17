# RE-007 #3916 · risk · part-risk-54

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: what does the second collection path do with zero and multiple deficits?

## Observations

The seed list is empty. The FDE index and direct .eh_frame decoding agree on the
four ranges in offline.log. The catalogue covers 0x442db80 and 0x3beb390.
Neither 0x3914420 nor 0x4473d10 overlaps a registered window on the tested base.
The three caller FDEs contain direct calls at 0x3914520, 0x442dbc0 and 0x4473dc4.
Only the first caller's local fold is reconstructed here.

- 0x3914453 bypasses the loop for zero input count. The stride is 152 bytes.
  The call receives the record base and a pointer to a 16+4 byte stack copy from
  offsets 128 and 144. Two adjacent parameter bytes feed ecx and r8d.
- Result storage starts at rsp+16. A zero third word branches at 0x391452d
  to capacity testing and optional release (0x39145ed) before continuing.
  A nonzero length encounters a NEG/JO sentinel check on the first word.
  For ordinary capacities the path grows the outer buffer if full, copies
  the key and all three result words to offsets 0, 24, 32 and 40 of a
  48-byte slot, increments once and rejoins at 0x3914494.
- The other small consumer calls 0x35c3200 at 0x442dbd2. Its existing
  relocation-qualified proof remains reproducible (last line of offline.log).

## Interpretation and limits

`src/node115-risk-deficit-consume/grouped.rs` models the first path as appending
one owned vector per qualifying user, including repeated keys. The first 80
bytes use the existing UserState model. Bytes 80..128 remain opaque. Names,
record types and Vec interpretation are inferred. The existing am module
provides margin_deficits, using the clearinghouse tiers, resolver, user state
and position summary modules. scan uses Rayon 1.10.0/core 1.12.1 and a placeholder
HashMap. Indexmap 2.7.1 is pinned but unused directly by this fold. Jemalloc
0.6.0 is the allocator wrapper. extra remains an inlining device. The new
module is exercised from tests, outside the release driver.

The verifier follows post-call branches for synthetic lengths 1,0,2,0,1,
assuming valid non-sentinel capacities, zero capacity on empty and successful
growth. It compares the increment path to actual Rust output. The Rust fixture
checks balances -1, 0, -3, 1, 0 and isolated value 160-121-40 = -1.
Inverting JE in a private bytearray must select the two discarded entries.
This tests grouping given those lengths. It does not independently derive
the callee arithmetic, execute target code or emulate memory and allocations.
Unwind, allocator identity, the reserved sentinel, parallel merge and the large
caller remain open. No masks or new identity bytes. No registerable candidate
or gate change.

## Evidence

Change types: non-ui

Test results: Boat Linux AMD64 base 8dbdad3d120aeb760a406147b5d79cc3cfe5836f
plus this patch. Run from repo root with the versions in offline.log.
The existing dependency builds warn about static mut references and target cfgs.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-54-proof
python3 "$p/verify.py"
mkdir -p work/54tmp
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 TMPDIR=$PWD/work/54tmp python3 research/work-items/RE-007-node115-risk-deficit-consume/verify.py --rebuild
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: the prior extra helpers return only a count or first item.
The new fold preserves the incoming accumulator and both rows for key 3,
omits healthy entries and retains a later isolated-only group for key 1.

Runtime logs: [compact static comparison and Rust output](offline.log).
The final line is the separate existing release rebuild report.

An initial direct module declaration broke the older packet's main.rs digest
check. Restored main.rs unchanged and included it from tests/grouped_fold.rs
to compile the new module against the same definitions.
