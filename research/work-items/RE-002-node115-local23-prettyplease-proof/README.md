# RE-002 #3929 · From generated iterator bindings to DBIter

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Storage, vendored-crates, prettyplease. Assignment revision
`09bf261800fdc7f994a4165cc7a2968f48cd5aab`. The checkout advanced to
`ab5ab1cd752a69267468105365b65860bedcd530` during analysis. The vendor
tree, DB lock and artifact had no changes between those revisions.

## Finding

Which implementation receives the iterator operations when the native
receiver has the ArenaWrappedDBIter address point? The existing
`RE-001-node115-db-iterator-mode-dispatch` stopped at virtual offsets.
The `RE-002-node115-rocksdb-{arena-iter,db-iterator}-vtable` packets
identified the tables separately. Here six previously unlabelled arena
entries resolve to the corresponding DBIter entries **by direct tail
jump**, with an independently checked construction path for the inner
pointer. All coordinates are unrebased ELF VAs in hex.

| Inferred method | Caller | Virtual offset | Arena entry | Direct destination |
|---|---|---|---|---|
| SeekToFirst | 2a0dabb | 18 | 5dcbb10 | 5ea3ce0 |
| SeekToLast | 2a0daae | 20 | 5dcbb00 | 5ea9450 |
| Seek | 2a0dae5 | 28 | 5dcbaf0 | 5ea2e40 |
| SeekForPrev | 2a0dad8 | 30 | 5dcbae0 | 5ea85b0 |
| Next | 2398f6b | 38 | 5dcbad0 | 5ea26b0 |
| Prev | 2398ef4 | 40 | 5dcbac0 | 5ea7f10 |

Each caller passes R15 in RDI. The RIP-relative call slot has a
R_X86_64_RELATIVE relocation to a C adapter. These adapters load the
native receiver from [RDI] and dispatch through its first word. The two
keyed forms build a Slice from RSI and RDX at [RSP] and [RSP+8] and
pass RSP in RSI. The other four tail-dispatch without a key.

The RTTI name and base links identify two Iterator subclasses. At
address point 0x64ca558 each selected relocation leads to a complete
13-byte FDE containing ENDBR64, a load of RDI from [RDI+0x28] and E9.
RSI survives. In all six cases the signed displacement resolves exactly
to the independently relocated entry at 0x64cc0a0 plus the same virtual
offset. The inner call bypasses a second vtable lookup.

At 0x5dcd622 the outer construction path zeroes +0x28 and installs
0x64ca558. It passes RBX to 0x5dcd270. That routine saves the receiver
in RBX, passes storage in RDI at 0x5dcd30a and saves the pointer at
[RSP+0x50] across the call to 0x5e9de30. The callee installs 0x64cc0a0
at the start of this storage. The caller reloads the saved pointer and
writes it to [RBX+0x28] at 0x5dcd35c. This agrees with placement
construction in rocksdb/db/arena_wrapped_db_iter.cc. The log records
selected instruction groups along this path, with ordinary SysV
callee-save behavior assumed.

## Source boundary and limitations

Under `src/node115-db/vendor`, `prettyplease-0.2.37/Cargo.toml` identifies
the MIT OR Apache-2.0 comparison source. Its src/lib.rs unparse prints
a syn File and returns the printer output. bindgen-0.65.1 declares a
regular prettyplease dependency with requirement 0.2.0, but its lib.rs
formatter arm is cfg-gated and that feature is absent from the vendored
manifest. Formatter defaults to Rustfmt. librocksdb-sys-0.11.0+8.1.1
requests bindgen runtime without defaults. Its build.rs copies stored
bindings for GNU Linux x86-64 with no header override. The independent
node115-db Cargo.lock contains none of these three packages.

The method names follow the checked bindings-x86_64-unknown-linux-gnu.rs,
rocksdb/db/c.cc, include/rocksdb/iterator.h under rocksdb, and
rocksdb/db/arena_wrapped_db_iter.h. They assume compatible virtual order.
This establishes a conditional native ABI mapping. It leaves the live
receiver type at each call, original build graph, formatter use, exact
upstream versions and method semantics unresolved. A next check would
trace which iterator factory branches return this address point to
the two callers. No target ownership for prettyplease, implementation
comparison, normalization, build equivalence or gate credit is claimed.

## Evidence

Change types: non-ui

Test results: Static replay on macOS arm64 with Python 3.12.14 and
pyelftools 0.33. Exploratory GNU objdump 2.47.20260726 used -d -Mintel
with bounded start/stop VAs. Replay requires Python 3.11+ and pyelftools.
From the repository root run

```sh
python3 -B research/work-items/RE-002-node115-local23-prettyplease-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-prettyplease-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-prettyplease-proof && shasum -a 256 -c MANIFEST.sha256)
```

Proof of change: Six matching paths and 23 checked .eh_frame ranges
using signed PC-relative four-byte FDE starts. The verifier reads the
authenticated ELF directly. No catalogue bytes or prior packet outputs
are inputs. In-memory single-bit changes to the Seek field displacement
at 0x5dcbaf7 and jump displacement at 0x5dcbaf9 were separately rejected
by the local checks after authentication.

Runtime logs: [offline.log](offline.log) contains the raw static checks.
No target execution or network access. Central doctor and verification
logs were reviewed. Repository-wide tests were outside this scoped replay.
