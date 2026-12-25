# RE-005 #3912 TWAP detail string lengths on Linux x86-64 #115

Component action-wire, worker part-action-wire-09. Static input
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested source base 120f0989056f10690d71bf72f5fde8537d040ba5 plus this packet and the three new MIT Rust
files identified in offline.log. Source hashes in that log bind the replay.

## Evidence

Change types: non-ui

Proof of change: RE-010-node115-twap-action-wire limits strings to u32::MAX.
Its lib.rs checks conversion before encoding. The previous 6,000 vectors
and marker tests did not distinguish a rejected length from a narrow header
with a full-width copy count above that bound. The new native_string.rs
projects both counts without allocating the payload. The Cargo example
compares both nested fields of real order() to this projection for small
UTF-8 strings. Existing cancel(), uint(), boolean(), quantity() and order()
are unchanged. The only Cargo dependency is the local quantity preparation
adapter targeting src/node115-quantity-preparation/lib.rs. It supplies
coefficient and scale before the crate formats the size string.

Test results: debug and release each passed four existing tests and one new
test. 51/51 plans matched the static model, including 34 above u32::MAX.
30/30 array/map order tails matched for 15 lengths through 65,537 bytes.
The separate checked_header policy reproduces the source guard. No oversized
allocation or actual oversized encoder call was attempted. An initial edit
to lib.rs failed make verify because the prior RE-010 manifest pins its hash.
That edit was reverted. The new module is compiled by the example and test,
outside the pinned library API. Baseline doctor and verify passed after
restoration. Integration suite and catalogue checks are left to review.

Runtime logs: offline.log contains compiler versions, hashes, selected raw
instruction bytes, decoded operands, mutation failures, length/header/policy
rows and Cargo test output with build chatter omitted. Replay at repo root:

```sh
p=research/work-items/RE-005-node115-part-action-wire-09-proof
s=src/node115-twap-action-wire
(cd "$p" && sha256sum -c MANIFEST.sha256)
make doctor
make verify
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/aw09/build
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/aw09/build --release
```

## Observations

The verifier reads five .eh_frame records using the CIE pcrel/sdata4
encoding and checks full linear decode and direct jump destinations within
each extent. All addresses are ELF VAs. Seed candidates were empty. The
order call at 0x3c21783 leads to details, then 0x3c4bb99 to trigger.
The lengths from +0x30 and +0x10 respectively reach 0x41c6610 through
0x3c4bc13 and 0x3c4c024. The writer saves RDX in RBX. EBX and R13D drive
unsigned cuts 32, 256 and 65536. The marker helper at 0x3d52310 masks the
fixstr length to five bits. The wider cases store BL, rotate BP by eight
or byte-swap R13D. At 0x41c66ec capacity is compared with RBX. The growth
edge forwards RBX and rejoins at 0x41c66f6. The nonzero copy call reloads
RDX from RBX and resolves through GLOB_DAT 0x64df508 to memcpy. The length
update adds RBX. Two in-memory one-bit corruptions after digest validation
changed the first cutoff and the copy-count transfer. Each decoded cleanly
and failed its own operand check.

## Interpretation and limits

At 2^32 the modeled prefix returns to a0 while the requested copy count
is 4294967296. This is a conditional arithmetic result on a successful
writer path. Whether upstream records can ever supply such a string remains
open. The next check is the input producer's length domain. No native
execution, signing, allocation failure model, full CFG equivalence,
compiler identity, new registerable byte window or gate credit is claimed.
