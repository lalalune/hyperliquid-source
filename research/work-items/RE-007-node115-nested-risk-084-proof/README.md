# RE-007 #3916 · #115 book inputs at the lower destination limit

Risk, nested-risk-084. Static Linux x86-64 analysis at base
`35e1f98ed210f6f29a098700b47c42a10d8479a0`. All addresses are ELF VAs in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and scope

Does the third register passed by the destination guard affect the position
fold, and can the guard's missing fields be predicted without reading them?
The catalogue already registers both 622-byte guards (526 and 540 equal bytes)
and the 898-byte fold (830 equal bytes). The seed list is empty.
[Earlier guard work](../RE-007-node115-whole-dex-registry-proof/README.md)
recorded the register assignment and left consumption open.
[Shortfall placement](../RE-007-i3916-risk-rebuild-shortfall-operands/README.md)
covered the callee. This packet adds a data-only MIT layout probe, verifier
and raw log for the incoming edge and lower caller. No new membership,
production code, registry or gate change.

## Observed boundary

At 0x2c035f9 the guard conditionally selects the lookup result in RDI over
the default. It supplies RBX+0x148 in RSI and RBX in RDX. The indirect call
at 0x2c03607 uses the RELATIVE slot 0x64e7a70 for 0x3bebd70..0x3bec0f2.
Walking both successors of each conditional before the first full write
shows **no use of the incoming RDX value**. The tree path sets DL before
reading DL and replaces RDX at 0x3bebda7. The other paths zero EDX at
0x3bebdb9 or 0x3bebde1. A later RDX at 0x3bebeda comes from the iterator
call at 0x3bebed5. The initial whole-register check flagged the DL read.
The replay tracks the byte write separately and rejects a full incoming read.

The ten words in layout.rs use the real book and margin crates from
`src/node115-risk-initial-shortfall`. The object contains an 80-byte
relocation-free data record. Its fields agree with the following loads
and address calculations.

* The selected account supplies positions at +0 and balance at +72.
  The flat cursor advances 72 and takes the position at +8. The tree
  iterator returns the position in RDX. Both paths use RCX.
* The second input supplies row data and length at +8 and +16, hence
  house +0x150 and +0x158. Index scaling is three times 32 with mark at +32.
* The checked multiply at 0x3bebf1c uses position +16. Loads at
  0x3bebf27..0x3bebf31 take mode, divisor and isolated balance at +0/+4/+8.
  Both division widths compare mode with one. The isolated add uses RCX.

These support the two-input UserState/Oracle interpretation. Original type
names and formal arity remain unknown. The guard's support::shortfall and
lookup are ABI stand-ins. The book summary and event adapters do not establish
production helper behavior. No summary call is required for these field loads.

## Placement evidence

[The earlier MIT guard probe](../RE-007-node115-dex-registry-limits/probe/)
builds twice with identical object bytes and reproduces its registered body.
The separate guard at 0x54f3710 supplies instruction-aligned peer destinations
for the compiler RELA fields. For each PC-relative reference the witness end
is four bytes past the field start. Recover the symbol or slot base as
destination minus four minus addend, requiring consistency across uses.
Compare S+A-P at the lower field directly. No machine code is patched.
The log columns give offset, ELF type (2 PC32, 4 PLT32, 9 GOTPCREL), addend,
symbol, peer VA, bytes, destination, GOT pointee and predicted signed value.
Local call targets and GOT pointees have FDE entries. The external unwind
resume uses its PLT entry. The peer is a second instance of the same guard,
so this tests shared placement conditional on corresponding references.
It does not independently recover helper implementations.

The .eh_frame_hdr search gives the record at 0x1189088. The next FDE
for 0x2c037a0 supplies the shared CIE and next LSDA. Assuming adjacent
tables, subtracting the compiler table length predicts 0x26c944.
Compare the CIE backlink and both PC32 fields plus all remaining bytes.

| Range | Unplaced equal | Equal with predictions |
|---|---:|---:|
| 0x2c03530..0x2c0379e | 526/622 | 622/622 |
| Lower FDE | 73/84 | 84/84 |
| LSDA | 36/36 | 36/36 |

Zero masks. All 24 code fields and three frame fields agree. This is a
placement candidate for the existing lower row. Shared personality code,
whole ELF linking, runtime reachability and full risk behavior remain open.

## Offline replay

From the repository root on Linux AMD64 with Python 3.11+, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0. The verifier uses temporary directories
under work/, locked offline release builds with two jobs, guard RUSTFLAGS
as logged, and rustc --edition=2021 --crate-type=lib -O --emit=obj for layout.
Only independent source is compiled. No target execution. The log includes
compiler hex, ELF records, raw differences, full instruction counts and
four in-memory rejection checks for a wrong slot, shifted LSDA, displaced
size and an incoming register read. The first make verify timed out in packet
verification. Its longer rerun passed before packet creation.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-risk-084-proof
python3 "$p/verify.py" > work/084.replay
diff -u "$p/offline.log" work/084.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
