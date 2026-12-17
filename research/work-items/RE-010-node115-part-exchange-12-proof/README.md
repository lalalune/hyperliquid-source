# RE-010 #3919 exchange 12 — fine-weight products in node #115

Linux x86-64, base 9daf9eb398a6d9318f8320303a9c3658aa72ce79 plus the
lib.rs digest in offline.log. Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The sole Rust unit in src/node115-outcome-fraction-scale is no_std with
no package dependencies. Its coarse_scale and fine_scale share scaled_u64.
The existing [scale proof](../RE-001-node115-outcome-dual-fraction-scales/)
ends before the products. The [account projection](../RE-001-node115-outcome-account-settlement-projection/)
uses coarse weights and a different overflow policy. This change adds
fine_products for the two local row fields downstream of fine_scale.

## Observations

The verifier reads the linked PC-relative FDE starts and ranges using the
known zPLR CIE at 0x103d604, checks complete sequential decode and resolves
three caller instructions via RELATIVE slot 0x64e7aa0. See offline.log for
addresses, raw instruction bytes, body hashes and opcode operands. Within
[0x3bf2be0,0x3bf442e), the fine value and saturating complement land at
rsp+0x58 and +0x200. RAX was cleared at 0x3bf2ebb for the borrow case.

* Calls at 0x3bf3430 and 0x3bf3732 use slot 0x64e7f30. After stack
  restoration, a dword of 2 at +0x500 skips that product path. Each
  fallthrough loads its own qword at +0x760. First weight zero branches
  to 0x3bf34bf. Second multiplication requires unsigned first weight
  <= 99,999,999, otherwise 0x3bf376a clears the result.
* At 0x3bf3470 and 0x3bf3780 unsigned MUL produces RDX:RAX. MOV preserves
  OF for SETO, so AL records whether the upper half is nonzero. R14 holds
  the original low half. CMP against 2^63 minus two followed by MOV ECX,0
  preserves flags for CMOVA. CMOVNE after TEST AL,AL independently zeroes
  the result on overflow. Both zero shortcuts rejoin the same stores.
* The weight, factor and R14 land at +0x4a8/+0x4b0/+0x4b8. Relative to
  the +0x250 source of the 0x288-byte memcpy calls, these are row offsets
  0x258/0x260/0x268. Product stores are 0x3bf353a and 0x3bf380e.

## Interpretation and limits

For each reached store, retain the exact unsigned product through
9,223,372,036,854,775,806 inclusive and write zero above it. In particular
a weight of two times 2^63+1 must yield zero despite a low word of two.
The Rust pair projects both conditional results with independent supplied
factors. It assumes normal helper returns, preserved stack locals and the
prior fine conversion. Row availability, helper semantics, factor units,
external admission, subsequent ledger effects and full CFG remain open.
No whole-FDE compiler match, registerable window or gate credit claimed.

## Evidence

Change types: non-ui

Test results: Run from the repository root with work/ present.

```sh
p=research/work-items/RE-010-node115-part-exchange-12-proof
python3 "$p/verify.py"
cargo +1.95.0 test -j2 --offline --locked --release --target-dir work/cargo12 --manifest-path src/node115-outcome-fraction-scale/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Six Rust tests pass including two new boundary tests.
The verifier builds the real library and compares 154 pairs against a
wide-integer high/low split with the decoded limit. Fixtures place products
of the input and 10^8 a quarter unit above the chosen integer. Three
in-memory corruptions after digest verification alter the bound, unsigned
condition and overflow selection. All fail at their changed instruction.
An initial probe displayed the immediate as signed in Capstone. The verifier
reduces the LEA sum modulo 2^64 to recover the unsigned register value.

Runtime logs: [offline.log](offline.log) records 308 matching fields and
the three negative controls. Static target comparison only. No captured
code ran. The new Rust and verifier are independently authored under MIT.
