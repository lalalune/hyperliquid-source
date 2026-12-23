# RE-004 #3913 · Fees · part-fees-06

Can the fee validator's borrowed iterator reach the correct outlined tree
step without taking the branch displacement from the iterator itself?
Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and reference packets at f9da05f51bbdb6ffc24375b003743eac78660f8a.
MIT project source. The offline log pins both tested Rust units by SHA-256.

## Change and registration candidate

The original lib.rs decodes 32-byte rows and materializes ordered vectors
from a ring or a logical tree. Keep those APIs and share their ordered fold
with iteration.rs, which implements a resumable borrowed FeeIter over alloc's
VecDeque and BTreeMap. Only core and alloc are required. The probe imports
the real crate source and takes the tree iterator method's address to obtain
an outlined specialization. No dependency or Cargo graph change.

At the base, research/catalogue/byte-coverage.json lists
`node115-fp-foundation-l1map-iter-4504fe0` at 66/70, differences +5..+8,
consistent with RE-001-i3906-foundation-l1map-iter-wave1. Candidate for
coordinator review is **70/70** on that same foundation row, four resolved
bytes and zero new extent. The 532-byte helper already has full credit as
node115-w20-sysroot-mono-37c7260. No scan, helper or gate increment.

## Observations

[Offline output](offline.txt) includes actual .eh_frame spans checked via
.eh_frame_hdr, Capstone x86-64 decodes, object hex, ELF RELA records,
linked hex and all pre-link differences. The validator calls the schedule
scan at 0x36a2651, the constructor at 0x36a2a98 and the step at 0x36a2ab6.
The scan's sole PLT32 at +0x404 (see ../RE-004-fees-schedule-scan/census.json)
and the independent route call at 0x44797b5 both resolve to 0x37c7260.
The probe's tree symbol agrees with the scan specialization up to the
instantiating crate suffix. These calls determine the destination before
the verifier decodes or compares the step. GNU ld --no-relax places the
two compiler sections at those caller-derived addresses. The wrapper has
one PLT32 at +5 with addend -4. No target displacement is supplied.

For the helper, reuse the scan packet's two Location addresses and GOT
slot as prior inputs. Check RELATIVE targets, navigate.rs paths and positions,
and the unwrap failure text reached from the GOT. Compare the linked location
payloads and pointed-to strings, allowing different path storage addresses.
The helper goes from 516/532 to 532/532 with two PC32 and two GOTPCREL
fields. This corroborates the callee, without independently discovering its
data placements. Neither code comparison masks bytes.

The step branches away for tag != 2. Otherwise it swaps in the second
span on first-span exhaustion, advances by 32 and returns the value at
row+24. Null RAX terminates the consumer before RDX is read. The tree path
uses node+96+20*i and node+8+8*i. The validator accumulates from -0.0 at
[rsp+8] using addsd through RDX. After separate [rsp+16] checks it reloads
[rsp+8] at 0x36a2d7d and branches above 1.0 at 0x36a2d8b.

## Inference and limits

The standard collections and [u8;20]/f64 types reproduce this layout and
control flow. Byte identity does not recover original source names or prove
which maps can be constructed. The tests exercise wrap, repeat exhaustion,
and a 64-key tree where skipping one half-ULP changes the final decision.
The old four tests retain the logical model and floating-point controls.
Relinking with a corrupt tree address (+16) fails at byte +5 alone. A
truncated step also fails. Only the two named code spans are compared.
Constructor, consumer code generation, unwind equality, complete data,
panic internals, economic interpretation and validator acceptance remain
outside this proof. Next check the constructor against the borrowed state.

## Evidence

Change types: non-ui

Test results: run from repository root with work/ present. make doctor
passed. make verify passed artifact and import checks then failed on the
unchanged src/node115-agent-erase-state/nonce.rs packet digest. Isolated
checks below passed. No full suite or hosted CI claim.

Proof of change: compare the registered four differing bytes with the
unmasked link and wrong-placement control in [offline.txt](offline.txt).

Runtime logs: [six offline Rust tests](tests.txt) and [static comparison](offline.txt).
No captured executable ran.

```sh
p=research/work-items/RE-004-node115-part-fees-06-proof
s=src/node115-fee-map-iteration
make doctor
make verify
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
CARGO_TARGET_DIR=work/f6cargo cargo +1.95.0 test --locked --offline -j2 --manifest-path "$s/Cargo.toml" -- --test-threads=1 >work/f6tests
sed -e "/^$/d" -e "s/; finished in .*//" work/f6tests | cmp - "$p/tests.txt"
python3 "$p/verify.py" >work/f6replay
cmp work/f6replay "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
