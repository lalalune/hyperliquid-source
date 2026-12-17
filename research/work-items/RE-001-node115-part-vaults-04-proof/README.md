# RE-001 #3925 · part-vaults-04 · #115 flat redistribution traversal

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Inspected base e32cc41f1576485e55ccdba707da6d3eed46713e. The generated seed list
is empty. No catalogue implementation window overlapped this FDE on inspection.
The index row agrees with the actual readelf FDE. No registration or gate change.

The existing [scalar packet](../RE-001-node115-vault-redistribution/README.md)
establishes the denominator and numerator guards. The [weight update packet](../RE-001-node115-vault-weight-update/README.md)
assumes native ring iteration. This extension recovers the physical flat
temporary traversal after selected addition. The crate has no external
dependencies. Its existing tests cover adversarial scalar inputs and 18,432
rational vectors. An initial lib.rs integration failed make verify because
the scalar packet pins that file and Cargo metadata. Restored the originals.
The new standalone flat.rs is compiled directly and included by tests/flat.rs,
with a cross-check against reweight_value. It is not exported by lib.rs.

## Observations

* The direct call at 0x44aee4c in [0x44ae810,0x44af2e1) enters
  [0x44ad9e0,0x44ae31f). Linear decoding consumes 2,367 bytes in 543
  instructions. All 75 jump destinations are internal instruction starts.
  This checks boundaries, without asserting reachability of every instruction.
* At 0x44ade57 the four words from rsp+0xb0 through +0xc8 enter
  r8, rdx, rcx, rsi. The unequal branch at 0x44ade7a sets tag 2.
  Stores at 0x44adea1..0x44adeb5 save tag and these words starting at
  rsp+0x10. At 0x44adf18 tag 2 enters 0x44adf70.
* Interpreting those words as capacity/base/head/count follows from their
  uses. Zero count exits to 0x44ae0c1 before loading head. Unsigned
  cmovb selects zero when head+1 is below capacity, otherwise the capacity
  survives. Negate/add/increment yields head+1 minus that selection.
  Count decrements once. The **old** head in rcx is shifted by five.
* The 16-byte load and low dword of the following qword form the key.
  Bytes 20..23 do not reach it. The double comes from +24. The common
  path initializes a zero result and even rejected numerators reach
  0x44ae056 (lookup), 0x44ae097 (entry), and 0x44ae0a2 (scalar store).
  Tag 2 loops back through 0x44ae0b5.

## Evidence

Change types: non-ui

Test results: Run from root on Linux AMD64 with the versions in offline.txt.

```sh
p=research/work-items/RE-001-node115-part-vaults-04-proof
make doctor
make verify
cargo +1.95.0 test -j2 --offline --locked --release --manifest-path src/node115-vault-redistribution/Cargo.toml --target-dir work/v04
python3 "$p/verify.py" >work/v04-replay
cmp work/v04-replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier checks the decoded walk, extracts stride,
key width, scalar offset and constants, and compares an indexed Python
reference with Rust slice chaining. All valid heads and lengths for
capacities 1..9 plus empty capacity, five signed unit pairs, 1,655 cases,
600 crossing the end, 5,775 ordered key/value comparisons. Cases include
threshold neighbors, nonfinite values, quotient overflow and signed saturation.
Three in-memory mutations bypass the target hash check and fail the walk check
(cmovbe, shift 4, scalar offset 20). No normalization masks.

Runtime logs: [Static disassembly and comparison](offline.txt), [ten Cargo tests](tests.txt).

Assumes initialized synthetic slot images, valid live rows, ordinary IEEE
rounding and normal helper returns. Invalid metadata rejection is a Rust
safety choice. No tree iteration, allocation, destination search, persistence,
permission inference, runtime target execution or compiler byte identity.
The interior walk is semantic evidence only. No new registerable full FDE.
