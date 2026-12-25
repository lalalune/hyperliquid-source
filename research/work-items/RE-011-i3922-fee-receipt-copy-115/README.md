# RE-011 #3922 · Fee history receipt copy

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `evm-rpc`. New credit is confined to a 354-byte `rust-alloc`
dependency window. MIT probe.

The [earlier compiler candidate](../RE-011-i3922-evm-rpc-rebuild-receipt-clone/)
had a 357-byte body with a modeled byte vector. Here the output reserves
one slot per input before extending it with cloned and converted receipts.
The [Rust witness](collect.rs) uses 80-byte logs with owned topic arrays
and `bytes::Bytes` payloads. It reproduces the caller's entire receipt loop
and its exceptional prefix cleanup. All addresses below are ELF virtual
addresses with exclusive ends.

| Function | CGUs | Raw equal | Equal outside RELA | Candidates |
| --- | ---: | ---: | ---: | ---: |
| `0x234ae90..0x234aff2` receipt copy | 3 | 322/354 | 322/322 | 1/124 |
| `0x23217f0..0x2321a27` log vector clone | 1 | 531/567 | 531/531 | 1/35 |
| `0x2315060..0x2315120` receipt vector drop | 3 | 168/192 | 168/168 | 19/298 |
| `0x2310540..0x231062f` log vector drop | 3 | 215/239 | 215/215 | 23/119 |
| `0x2309a30..0x2309a69` one log drop | 3 | 53/57 | 53/53 | 15/97 |

All five unwind comparisons are equal, including the CIE, call-frame
program, personality and any LSDA. The last four bodies have prior
registrations and receive no new credit. The multiple drop candidates
are distinguished by call destinations. These are per-function results
from two profiles of one source. The one-CGU receipt copy is 335 bytes
and the three-CGU log clone is 661 bytes. Both rejected objects are
retained alongside the positive comparisons.

## Caller, layout and ownership

The fee history vtable at `0x6445590` points to the poll `0x2a1fd20`
at offset 24. The absence check at `0x2a20d19` skips the copy.
Otherwise the poll loads the pointer and count from offsets `0x380` and
`0x388`, computes the end as the pointer plus 40 times the count and
calls `0x234ae90` at `0x2a20d44`. The output is at `rsp+0x1a8`.

- The copy checks the byte distance against `0x7ffffffffffffff8`.
  Empty output has pointer 8. Nonempty output goes through the observed
  jemalloc branches. The aligned small-size path remains in the object
  even though a nonempty, valid range is at least 40 bytes.
- Each iteration reads the two bytes at 33 and 32 and the qword at 24
  before cloning the leading log vector at `0x234af56`. The six bytes
  after offset 33 are padding. The nested clone walks 80-byte logs,
  clones 32-byte topic elements and dispatches the payload clone
  through the first vtable entry. The `Bytes` drop uses offset 32.
- The call-site range `[190,203)` has landing pad 322 relative to the
  outer entry. On unwind `0x234afd2` writes the completed count before
  `0x234afdf` drops only the initialized prefix. If that drop unwinds,
  the second landing pad at 348 enters the cleanup panic handler.
- The implementation transfers an exactly sized, uninitialized boxed
  slice into an empty vector with the same allocation layout. The
  safety argument is beside the sole unsafe block. These Rust names,
  types and allocation idiom are witnesses for the observed layout.
  The packet leaves the original spelling, actual payload vtables,
  complete fee-history poll and linked image open.

## Evidence and reproduction

The [rebuild](rebuild.py) reuses static ELF checks in the
[request-store packet](../RE-011-i3922-request-store-115/rebuild.py).
It binds every compiler PLT32 and GOTPCREL field, each four bytes
with addend −4. Separate placement must reproduce every target byte.
The [unplaced objects](bodies.bin) supply raw credit. The
[records](records.json) include all differing offsets, the equal-size
FDE scan, call destinations, frame data, source digests and alternate
objects. No opcode or branch relaxation is used.

Run from repository root. The rebuild uses Linux x86-64 with
pyelftools 0.33, rustc and Cargo 1.95.0, edition 2021, opt-level 3,
overflow checks, ThinLTO and the [offline dependency lock](../RE-011-i3918-evm-logdata-drops-raw-equal-115/Cargo.lock)
for bytes 1.11.1 and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-011-i3922-fee-receipt-copy-115
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
RAYON_NUM_THREADS=2 python3 -B "$p/rebuild.py" --rebuild
python3 -B -m unittest discover -s tests -p test_evm_rpc_i3922_fee_receipt_copy_115.py
```

The [non-UI offline log](offline.log) records two independent builds
per profile and three Rust tests. They cover all 561 subranges of 32
receipts, gas boundaries, both drop orders and an injected clone panic
at each of eight positions. Fault injection uses a test-only Clone.
The static controls reject truncation, opcode corruption, each omitted
relocation and each shifted binding. No captured code runs. No first-party
credit or component gate changes.
