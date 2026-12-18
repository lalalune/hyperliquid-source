# RE-006 #3915 • cancellation calls and exception routes

Orderbook. Linux x86-64 node #115 only, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e3a5aed7f52e31405c15fd34a23f2b8d666f4dcc. This checks whether the
[existing reconstruction](../RE-006-node115-orderbook-cancel-by-id-match/)
reproduces both upper cancellation bodies after resolving every RELA
field, including on exception paths. Static analysis only.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0.

```sh
d=research/work-items/RE-006-i3915-cancel-id-link
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/verify.py" >work/cancel-id-link.log
diff -u "$d/offline.log" work/cancel-id-link.log
python3 -m unittest tests.test_orderbook_cancel_by_id_match_115 -v
```

The verifier calls the original census.build twice in fresh directories
under work/ with affinity limited to four CPUs. That builds the MIT
lib_jem.rs as an edition 2021 PIE rlib with opt-level 3, overflow checks,
embedded bitcode and 256 codegen units. A ThinLTO link with save-temps
and unresolved externs ignored retains the Rust object sections.
Neither the link product nor the capture runs. See [offline.log](offline.log)
for hashes, raw differences, field positions, witness instructions,
frame bytes, exception bytes and controls.

## Observations

All addresses are ELF VAs. Ranges are half open. The per-item loop
calls each entry at caller +0x137. Each complete 1,589-byte STT_FUNC
reproduces the prior unlinked bytes at the original source offset. The
second shares offset zero with the lower copy in that packet.

| Caller | FDE code range | Source offset | Frame | LSDA |
|---|---|---:|---|---|
| 0x5864a40 | 0x55f77c0..0x55f7df5 | 1589 | 0x135eda4 | 0x3b6444 |
| 0x5866670 | 0x55f8530..0x55f8b65 | 0 | 0x135ee4c | 0x3b64d8 |

Each body has 1,517 equal bytes before placement. There are 16 PLT32,
five GOTPCREL and one PC32 fields per object. All are four bytes wide,
zero in the object, with addend -4. Placement uses S+A-P for a direct
destination, GOT slot or Location address, respectively. The 44 fields
account for all 144 differences. Both placed bodies compare equal over
3,178 bytes with no remaining mask.

These comparisons use knowledge of #115. Prior disassembly guided
witness selection. For 20 fields per body the replay decodes the
operand of a corresponding instruction outside the pair, starting at
the witness FDE boundary. The two large callers 0x55650b0 and 0x5561980
supply the layout-specific perp and spot cancellation destinations at
+0x2a0e and +0x2c8d. Both lookup sequences use the same two targets as
0x58f9270 and 0x58f9900. The bounds Location resolves through RELATIVE
to `l1/src/books.rs` at line 14, column 16. This checks the shared
Location address. The projection has its own source file and line.

The remaining two fields per body use the opposite cancellation
layout at +0x3a0 and +0x430. These correlated checks establish that
the layouts agree on guard order. The [lifecycle comparison](../RE-006-node115-orderbook-p03-lifecycle/)
has identical unplaced bodies at 0x58f7f40 and 0x58f7a30, so the order
is not independently predicted from their Rust definitions.

## Unwind comparison

Both 84-byte frames and both 52-byte exception tables end precisely at
the next function's corresponding record. Subtracting the object
lengths from those next starts predicts the four starts above. The
shared 32-byte CIE at 0x103d604 comes from the adjacent frames.
The verifier places its personality pointer using the unique RELATIVE
slot 0x64efa28 for the separately compared std function 0x5cad7b0.
It places the CIE back-reference, start PC and LSDA displacement in each
frame. All 304 metadata bytes agree, counting the CIE once.

The seven call-site rows in each LSDA distinguish two cleanup paths.
Offsets below are relative to either cancellation entry.

* The indirect call through slot +0x38 at +0x495 unwinds to +0x5eb.
  This path compares EBP with 0x1a2 and passes stack +0x110 to the
  drop at +0x5fe on inequality.
* The calls at +0x53d and +0x56e unwind to +0x60b. Here the comparison
  uses the word at stack +0xa0 and passes that address to the drop at
  +0x622 on inequality.
* Both drops target 0x5630000. Their exception entries use action 1
  with landing pads +0x605 and +0x62f, respectively. Both pads use the
  panic-in-cleanup slot. An equal tag bypasses the drop and reaches
  +0x627, which passes the saved exception to the resume call at +0x62a.

## Limits and controls

The observer and timer names follow the Rust projection. The observer
object, vtable target, helper implementations, source provenance of
the original executable and whole-component layout remain open.
This checks two previously registered windows. The prior registration
test requires the original rows unchanged. No duplicate registration,
extra bytes or gate change.

Per body, 35 controls reject a short function, a missing field, wrong
kind and addend, 22 shifted destinations, three code corruptions,
one exception-table change, two tag changes, two unwind pointer
shifts and a CFI change. Next identify the observer implementations
reaching slot +0x38 and check the caller's vtable construction.
