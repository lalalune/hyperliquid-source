# RE-002 #3929 alloy-eips fee computation and caller policy

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `8bfb832d39260c14121e8cb9d18e0cb0d185b0b3`. Scope is this packet only.

## Observations

The four unversioned z_vendor files in RE-002-node115-vendor-inventory
agree with the ELF and RE-002-build-provenance (first directory offset
0x43ead9, four occurrences). The 24 R_X86_64_RELATIVE records pointing
to their full paths yield 15 distinct file/line/column combinations.
offline.log lists them including duplicates counted per path. No alloy-eips
fork pin follows from those records.

The catalogue assigns 0x143e6d0..0x143e8fe to an alloy-eips 2.5.0 rebuild
(node115-ovf-vendor-143e6d0). The checked-in 2.1.1 helpers.rs independently
reproduces all 490 unrelocated bytes of that same 558-byte FDE, including
13 local branches. All 68 differing bytes are disp32 fields identified
by 7 PC32 and 10 GOTPCREL object relocations. Each field ends at its
instruction boundary. The seven LEAs agree on remapped path, length, line
and column through the rebuilt object's own data relocations. The ten
calls resolve through five slots to five target addresses in offline.log.
Names there are inferred from aligned object symbols. The verifier checks
the observed bindings, without establishing callee body equivalence.

The public comparator is src/node115-db/vendor/alloy-eips-2.1.1
(MIT OR Apache-2.0, .cargo_vcs_info.json reports
7ac706c5fb3510ab648518e16dba0e29d5b7aeb7, crates/eips).
The thinlto_w3_revm41 and zforks_w4_math_serde_rpc harness locks under
RE-001-node115-wave20-unattributed-a-census/harness respectively record
2.1.1 checksum ea4c0453065b9206acc0f869a258dc8dcbbd595e144b4446f2c493a24a814d1f
and 2.5.0 checksum e01905444bd2fc330673f11d2466c0f54e8488f7ce3132b6a5e6497916fca765.
These are reconstruction inputs. Only the local 2.1.1 file was rebuilt here.
Its SHA-256 is pinned in verify.py. replay.rs supplies the two u128 fields
and gas-limit constant from basefee.rs and constants.rs and includes
the unchanged helpers file. Rust 1.95.0, edition 2021, -O, overflow checks
enabled and path remapping suffice for this comparison. The native version,
private edits elsewhere, features, Cargo graph and exact profile remain open.

## Native boundary

Scanning .text for FF 15 / FF 25 RIP-relative edges to slot 0x64df860
(relative addend 0x143e6d0) yields eight calls in six FDEs. The verifier
checks raw PC-relative FDE headers against the index and decodes from
each start. The slices in offline.log are linear instruction context.

* The registered 0x42131e0 wrapper branches on tag 1. It passes used gas,
  limit and prior fee from +0x230, +0x228 and +8 with denominator 8 and
  elasticity 2. Missing fee returns 100000000. A result below 100000001
  is replaced with 100000000.
* Five additional sites repeat that policy using a preloaded default,
  JNE around the calculation and unsigned CMOVAE. In 0x2a4bed0 both
  sites use tag offset 0x3ef0 from the pointer loaded at RBX+0xb00.
  In 0x2a53630 both use 0x3b40 instead. In 0x433dc40 the tag is at
  R15+RAX. All five retain identical field distances from the tag.
  This localizes the floor to caller code. The public helper itself
  returns the parent fee on zero denominator, elasticity or gas target
  and allows decreases via saturating subtraction.
* 0x2a2143a and 0x41fa02c lack this immediate clamp sequence. No claim
  about later policy, indirect register calls or runtime reachability.

Coordinator leads are the five inline sites, with exact PCs in offline.log.
No additional registered bytes requested. The larger callers have no
full-function rebuild here. No progress or gate changes.

## Evidence

Change types: non-ui

Test results: Run from the checkout root with the #115 FDE index present.
The submitted commit identifies the tested packet. Linux AMD64, Python 3
with pyelftools and Capstone, rustc +1.95.0. No Cargo build or network.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-eips-proof
python3 "$p/verify.py" > work/alloy-eips-replay.log
diff -u "$p/offline.log" work/alloy-eips-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The alternative source match limits version attribution.
A flipped prologue byte fails the body check. Redirecting the addition
panic to the subtraction slot leaves the masked comparison intact and
fails the separate call check.

Runtime logs: [Static offline replay](offline.log) from the Python command
above. No captured execution, helper execution or whole-node equivalence.
