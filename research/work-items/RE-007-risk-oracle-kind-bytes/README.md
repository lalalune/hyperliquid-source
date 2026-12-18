# RE-007 #3916 · How do the Oracle key and vector visitors handle raw bytes?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source model and harness at 9a8b13e0d1 plus the
[EMA comparator](../RE-007-risk-oracle-ema/). Addresses are ELF VAs
with exclusive ends. No gate change.

## Observations

| Target FDE | Caller FDE and call | Raw equal | Outside RELA | Placed |
|---|---|---:|---:|---:|
| 0x18779f0..0x1877b67 | 0x1bcc7d0 + 0x452 | 321/375 | 319/319 | 375/375 |
| 0x2684b60..0x2684d1f | 0x19bc3a0 + 0x4d9 | 400/447 | 399/399 | 447/447 |

Each caller writes a start, end and zero count and passes the cursor
by address. The [offline log](offline.log) includes both call slices,
caller hashes, full object and target text, negative controls, unwind,
data and helper comparisons. The [records](records.json) retain each
RELA, destination and raw mismatch. [bodies.bin](bodies.bin) contains
only pre-link output from the Rust builds.

* 0x18779f0 reports length index zero on null or empty input. Its
  descriptor at 0x641f8c0 points to the 54 bytes at 0x5cd033 naming
  `tuple variant ReferenceOracleKey::Perp with 2 elements`. Vtable
  0x641ce90 has the Expected method at +24. On a nonempty cursor,
  0x1877a46 passes the first unsigned byte to 0x24060a0. That helper
  calls 0x18be120 at 0x2406104 and returns the result. The tag store
  at 0x18be19d sets 6 on normal return. The caller requires 9 at
  0x1877a50 to continue to the second byte. This explains why the
  emitted length-one case does not imply a reachable two-byte success.
* 0x2684b60 clamps initial allocation to 0x2aaa elements (10,922)
  and scales by 96. The empty case stores length zero and tag 9 at
  0x2684cb0..0x2684cc3. On a valid nonempty slice with successful
  allocation it formats an invalid-type error for the first byte.
  0x2684c53 calls 0x18be120 and the following code copies the error
  before freeing the allocation via 0x64df4a0.
* The two inlined formatters reference 0x642cc18 and 0x642cbd8.
  Their +24 slots select 0x22f5b60 and 0x22f5ae0. In the objects the
  equivalent two ABS64 relocations name distinct implementations.
  Both methods and their PC32 literals agree after placement. The
  target strings are `enum OracleKind` and `tuple struct OracleKindMap`.
  The Location at 0x642e2b8 resolves through 0x4366e1 to the 64-byte
  serde_core value.rs path, line 1096 column 17.

These observations assume normal returns and valid cursor and output
storage. Only the byte-slice specializations are compared. The rejected
values say nothing about the ordinary MessagePack array and map paths.

## Implementation and controls

[entry.rs](entry.rs) uses the [repository type model](../RE-001-node115-foundation-bytes-visit-seq-cgu/harness/l/src/oracle_hip3.rs)
and the explicit unsigned-byte visitor technique of the
[PerpData comparison](../RE-007-risk-perp-data-byte-visitor/).
The fully derived Oracle build emitted 280 and 598 bytes, with both
byte errors out of line. An LLVM inline threshold of 400 changed these
to 226 and 451, including the wrong inlining of the Perp call.
Here the two unsigned-byte errors inline and the probe retains Perp
and invalid_length separately. The nested type
OracleKindMap of three OraclePx values is consistent with the 96-byte
stride. Its element types and the variant set remain hypotheses.
There is no general OracleKind decoder here.

Both complete STT_FUNC bodies must repeat exactly. The comparator
reuses the EMA placement and data routines with this packet's address
tables. Only the 26 four-byte text RELAs are excluded from outside
counts. All addends are -4. The placements use observed destinations.
The exact comparison rejects both one-byte shifts per body, all 822
individual low-bit flips and all 26 single redirects. Only the 104
in-field flips survive masking. The two object hashes are distinct.
The derived key visitor is allocated to risk and the generic VecVisitor
to serde_core 1.0.229 in the risk shard. No other windows receive credit.

The key FDE at 0xcd9d44 matches through the CFA program and has no
LSDA. For the vector FDE at 0x11291f8 the object CFA program ends
with four extra zero DW_CFA_nop bytes following the final offset
operand. The verifier requires exactly this difference. CIE, personality,
LSDA at 0x22b8e0, four call-site rows, filters and types agree.
The Display forwarder matches all 16 bytes. Perp and invalid_length
qualify outside their own fields.

The same builds supply the full 154-byte Error::custom at 0x18be120.
Both callers select it. Its four GOTPCREL fields select format_inner,
malloc, memcpy and handle_error. All bytes agree after placement and
its unwind program matches. Taking the address of custom in a third
build (--cfg retain_custom) preserves both visitor bodies but emits a
157-byte helper. The extra instruction at +0x80 is `mov rax, rbx`
before the epilogue. This supports elimination of an unused return
register when custom has only direct callers. No helper is counted
again. Transitive helpers, runtime allocation, link layout, wire
semantics and component identity remain open. Next compare the
ordinary array visitor with the same map element model.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, rustc and Cargo 1.95.0 and LLVM 22.1.2.
[run.sh](run.sh) uses the [locked graph](../RE-007-risk-spot-clearinghouse-sequence/Cargo.lock)
offline. It compiles twice plus one control with opt-level 3, overflow checks, 16 CGUs,
ThinLTO import limit 75 and a no-op final linker. No probe or node
execution. Across checkouts compiler symbol IDs are compared by reuse
pattern. The archived object bytes must agree exactly. Initial export
adds --write to run.sh and runs make catalogue after registration.

```sh
p=research/work-items/RE-007-risk-oracle-kind-bytes
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/run.sh" >work/risk-oracle-kind.log
cmp "$p/offline.log" work/risk-oracle-kind.log
python3 -B "$p/register.py"
make verify catalogue-check
```
