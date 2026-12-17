# RE-002 #3929 · alloy-rpc-types-eth · node #115

Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Packet scope is the two source locations and their native consumers.
No registration or gate change.

## Source comparison

RE-002-node115-vendor-inventory/inventory.json lists two files and
RE-002-build-provenance/provenance-115.json calls the directory exact.
Both leave the version null. The two RELATIVE records resolve under
/home/ubuntu/hl/code_Mainnet/z_vendor/alloy-rpc-types-eth/src/.
Neither supplies a Cargo version or proves an unmodified crate.

sources.py reads six existing RE-002-node115 harness locks as candidate
pins and checks the registry archive checksums before reading source.
sources.log gives harness, version, archive SHA-256 and exact line matches
(filter then transaction, including column). For both hits it records
archive VCS revision and both complete source file hashes in that order.
2.0.5 and 2.1.1 have identical files for BOTH paths despite different
revisions. 2.5.0 retains only the fee expression at the tested position.
0.9.2, 1.0.23 and 1.7.3 miss both. This sample cannot separate the two
hits, exclude other versions or local edits, or establish features, forks,
compiler flags or the private lock. The 1.95.0 compiler is a replay choice
consistent with build provenance. No full upstream crate was compiled.

## Native observations and interpretation

verify.py checks four PC-relative .eh_frame records against the indexed
ranges, decodes each extent, and follows selected direct edges, table
edges and relocated pointers. offline.log gives raw frame hashes and
the transaction arithmetic. Addresses are unrebased hex. No masks.

* 171fb30 writes qword 4 at rsp+2c0 and passes that address in RSI,
  with RDX pointing at rsp+e8, at call 17201a5 to 16ef450.
  The callee saves RSI in R14 and RDX in R15. Its [RDX+20] dword
  selects the base-present arm on equality to 1. Base is a qword at +28.
  The three signed dword tables use index tag-3 for tag >=3 and 3
  otherwise. We examine slots 0 through 4 only. Shared slot 3 compares
  ECX with 2. Validity of every hypothetical input tag is unknown.
* Inferred u128 fee projection from the loads and branches follows.
  Tags 0,1,6 read cap at +90 and priority at +a0. Tags 2,5,7 use
  +50 and +60. Tags 3 and 4 use +40 and +50 respectively for cap
  and skip priority. With no base the output is cap. With base above
  cap it is base. Otherwise it is base plus min(cap-base, priority),
  using the entire difference for tags 3 and 4. Thus the observed
  tag-4 caller gets cap or the larger base. Stores at 16ef5da/de
  give high and low halves at output +18/+10. The 1b0-byte copy
  uses an external memcpy GLOB_DAT at 64df508, unresolved at runtime
  in this static analysis.
* Carry at 16ef580 leads to transaction/mod.rs 194:17 and the add
  overflow helper. This is a retained check. The projected sum is
  bounded by cap on this path. No triggered panic is inferred.
* 1d6be42 calls 26e6df0. At 26e8732 an unsigned comparison against
  four skips the 27-byte topics error on <=4. A separate index-equals-4
  branch at 26e90b0 passes (4,4,location) to the bounds helper for
  filter.rs 1072:21. These agree with the candidate deserializer's
  length guard and four-element assignment. The whole containing frame
  and error constructor remain unattributed.

fee.rs independently projects only the arithmetic. Its 131 bytes differ
in extent and dispatch from the 468-byte frame. Two mnemonic runs agree
with different registers. The 768 model tests use a separate clamped
formula and synthetic buffers. They do not exercise node code. No full
CFG, ABI, cleanup, helper equivalence or private caller semantics claimed.
Neither frame had a same-start window in the inspected byte catalogue.
No registerable byte match.

## Evidence

Change types: non-ui

Test results: Run from the repository root on Boat with Python 3,
Capstone 5.0.7, pyelftools 0.32 and rustc +1.95.0. Initial make doctor
and make verify passed. Exact rebuild remains unavailable.

Proof of change: The offline replay resolves both location consumers,
checks 15 table edges and rejects a one-bit change to the first entry
independently of the ELF hash. Only the new Rust test binary runs.

Runtime logs: offline.log and sources.log. For a cold archive cache
use python3 "$p/sources.py" --fetch once to obtain only the six pinned
public inputs under work/. The ELF and Rust replay needs no archives.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-alloy-rpc-types-eth-proof
python3 "$p/verify.py" >work/alloy-eth.log
diff -u "$p/offline.log" work/alloy-eth.log
python3 "$p/sources.py" >work/alloy-sources.log
diff -u "$p/sources.log" work/alloy-sources.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
