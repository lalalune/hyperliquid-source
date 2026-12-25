# RE-002 #3929 — wyz address niches at the #115 bitmap caller

Foundation / vendored-crates, offline static evidence. Revision
`acfbcad1c2be4fd8e89034cbe6b57f96a8541a33`. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Finding

A decoder must test the first pointer **before** interpreting offset 16.
Offset 16 doubles as a nullable head address and a single-word mask.
Three independent null tests fit the vendored Rust types. The outer test
uses the slice data pointer. The inner two use the addresses inside optional
partial elements. Changing the mutability marker leaves all three tests
unchanged in this build.

The prior bitvec packet established dispatch and source coordinate drift.
The radium packet examined the writes. This comparison isolates which
zero values select the variants and measures the layout through source
accessors, including a direct wyz option probe.

## Evidence

ELF virtual addresses before load bias. The verifier reads three FDEs
using CIE 0xca6ed8 (signed PC-relative 4-byte start), decodes each range
and checks selected instructions. The log gives the full range hashes.

* At 0x5bdf6e8 the indirect call returns data at S = rsp+24. Zero count
  selects 0x5bdf210 via 0x5bdf6a3. This stores 8 at S, zeros 16 bytes
  at S+8 and writes zero at S+40. The nonzero aligned value 8 fits an
  empty slice pointer. No dereference is needed. Both partial elements
  are absent and the length check skips the body call.
* The one-element choice at 0x5bdf6be in the interior case selects
  0x5bdf310. Its success path writes RSI at +8, RDX at +16, bounds at
  +24/+25 and zero at +0. At 0x5bdf6f3 that zero jumps to 0x5bdf835.
  The caller reloads +8/+16 as pointer/mask and joins the tail clear
  at 0x5bdf83f. Reading +16 as a head pointer here would be incorrect.
* Otherwise +8 is the body count scaled by eight for the call,
  +16/+24 are head pointer/mask and +40/+48 are tail pointer/mask.
  Tests at 0x5bdf70d and 0x5bdf72e gate the edge writes. The tail mask
  load precedes the presence test. No value is inferred for unused bytes.

## Source test and controls

Under `src/node115-db/vendor`, MIT wyz-0.5.1/src/comu.rs defines
Address with NonNull and a mutability marker. Referential maps the slice
address to a reference. bitvec-1.1.1/src/domain.rs uses that reference for
Region.body and an Address for PartialElement.elem. Its default Region
has an empty body and absent edges. Its manifest requests wyz 0.5 with
defaults disabled.

The log lists byte sizes for Address, Option<Address>, PartialElement,
Option<PartialElement>, Domain and Option<raw mutable pointer>, in order.
For usize these are 8, 8, 24, 24, 64 and 16. The nullable raw pointer
control needs extra space. Both Const and Mut yield identical machine
code for checking Option<Address> and identifying Region. Separate
Region accessors test +16/+40, and the Enclave read confirms +8/+16.
The two default constructors each match all 26 target bytes without
relocations or masks. With u32, the outer test survives but the tail
moves to +32 and the empty constructor differs at zero-based offsets
6 and 20. Changing only the caller displacement at 0x5bdf707 in memory
to select +32 fails the consumer check independently of the ELF hash.

## Replay

From the repository root with work/ available, Python 3.12.14, Capstone
5.0.7 (x86-64 Intel), pyelftools 0.33 and installed rustc 1.95.0 Linux
x86-64 target libraries were used.

```sh
P=research/work-items/RE-002-node115-local23-wyz-proof
python3 -B "$P/verify.py" >work/recheck
diff "$P/offline.log" work/recheck
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

Direct rustc builds use -O and overflow checks, no Cargo features,
explicit radium width cfgs and temporary rlibs under work/. Only the
probe object is inspected. Neither probe nor target is executed.

The sizes are build observations. The target establishes accessed slots,
without proving the entire record extent, a stable ABI, unique source
type, exact dependency versions or original features. The earlier
bitvec location evidence favors 1.0.1 over this checkout's 1.1.1.
The wyz manifest describes the independent build. A distinct retained
wyz source coordinate or authenticated dependency lock would be needed
to narrow provenance. No new coverage or completion credit.
