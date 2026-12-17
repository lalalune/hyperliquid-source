# RE-002 #3929 · Hyper fork remote constructor on node #115

Linux x86-64 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base checkout `b7afab26968638c5f50e58fd5f8796fe725a398a`. Scope is the
dependency boundary inside the native client. Only this packet changes.

## Observations

The verifier reproduces the 200 .rodata prefixes starting at file offset
0x4305e9 in RE-002-build-provenance and the exact 25-file set from
RE-002-node115-vendor-inventory. Neither pins a version. The
RE-002-i3929-hyper-fork-tracing-log-census harness Cargo.lock pins the
public comparison archive hyper 0.14.16 (MIT). In its
src/client/connect/http.rs, lines 476–503 construct preferred and fallback
remotes. Lines 511–525 carry only addresses and timeout, dividing the
duration by the address count at 518:57. The node zero-divisor edge at
0x2e7da0c leads to a 53-byte diagnostic and RELATIVE Location 0x645a230
at z_forks/hyper-fork/src/client/connect/http.rs **546:55**. This gives
a local +28 line displacement. The +42 later in the file reported by
RE-002-node115-private-forks-provenance cannot be applied uniformly.
The other cold edge points to core time.rs 201:18 under the same rustc
commit as the probe. The private revision, feature graph and build flags
remain unknown. The archive is a comparator only.

The indexed starts were checked against three pcrel .eh_frame records.
In the 0x2e7c100 caller, stores at 0x2e7cedf and 0x2e7cee8 populate two
16-byte halves on one path. Four direct calls at 0x2e7cf35, 0x2e7d0a5,
0x2e7d1d4 and 0x2e7d252 all supply rsp+0x1a0 in r9. The callee
[0x2e7d9e0,0x2e7db4f) copies those 32 bytes to output +0x28.
At 0x15aeb38 the poll code tests a 16-bit tag there against 2 and
branches on inequality to a block referencing the fork print template.
This corroborates RE-002-i3929-hyper-fork-patch-emulation. The verifier
does not trace every move between construction and polling.

## Reconstruction and limits

Inferred ConnectingTcpRemote::new takes an owned string-like value, an
address iterator, optional duration and optional address. Field names and
types in remote.rs model the ABI. The r8d sentinel 1,000,000,000 skips
division. Otherwise the divisor is the low 32 bits of the difference of
iterator end and current pointers shifted right five. The override is
copied after that calculation and never selects the divisor. Thus even a
single selected address keeps a budget divided by the remaining list
length. A zero divisor takes the panic edge even with an override.
Reachability of that input from a real request remains open.

* Coordinator candidate [0x2e7d9e0,0x2e7dad2) has **242 raw equal bytes**
  through ret in both saved object and linked probe. No masks. Two cold
  exits leave this interval. No overlapping window in the base catalogue.
* The next 54 bytes differ from the probe's 48. The probe shares one
  expect_failed call via a jump. The node calls via 0x64df770 twice.
  Standalone optimized library trial gave 370 bytes, then a ThinLTO
  trial with addresses declared last gave 361 with different store order.
  Moving addresses after name recovered the normal store order.
* LSDA 0x28c4dc (ULEB start 242, length 52, landing 296) identifies
  cleanup [0x2e7db08,0x2e7db4f). Against object +290, 55/55 bytes
  outside four rel32 fields agree. Excluded object offsets 314, 329,
  349 and 357 are four bytes each. Object symbols suggest unwind resume
  and jemalloc sized deallocation. The log resolves target slots, without
  proving helper equivalence, panic data equality or unwind equivalence.
  No full FDE, registry, component or whole ELF credit.

## Evidence

Test results: make doctor, make verify and make reproduce passed on the
base. Doctor reports exact rebuild readiness false. Only the independent
probe tests run as native code. The captured ELF is read as data.
Proof of change: verify.py checks branch destinations, caller arguments,
relocations and raw rebuild bytes, then rejects three individual bit flips
inside the comparison after digest validation.
Runtime logs: offline.log includes both byte streams and Rust test results.
Replay from repository root with the locked build dependencies cached.
The optional archive was obtained from
https://static.crates.io/crates/hyper/hyper-0.14.16.crate as work/h.crate.
Omit its argument to skip the public source check. Cargo uses the default
hardlinked release output on Linux.

```sh
p=research/work-items/RE-002-node115-dep-forks-hyper-fork-proof
python3 "$p/verify.py" work/h.crate
CARGO_TARGET_DIR=$PWD/work/hcbuild RUSTFLAGS="-Csave-temps" cargo +1.95.0 test --locked --offline --release -j2 --manifest-path "$p/Cargo.toml" -- --test-threads=1
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
