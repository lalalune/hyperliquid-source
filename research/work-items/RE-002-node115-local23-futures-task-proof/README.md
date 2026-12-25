# RE-002 #3929 · Where the third futures-task waker goes on #115

Worker local23-futures-task, foundation / vendored-crates. Linux x86-64
hl-node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `3ec973d625a1aced38545d4d46000651ed099323`. Static only.
This packet adds the verifier, its offline output, this interpretation and
a relative manifest. No new windows or gate changes.

## Result for integration

RE-002-i3929-p01-futures-noop-waker left the poll at 0x2ccd350 open.
RE-015-node115-futures-noop-waker established its stack table.
The current catalogue separately identifies the caller as Hyper
Receiver::try_recv. The new evidence connects its Context through the
Tokio queue retry to the actual clone and wake_by_ref slots, and locates
the drop on both normal paths and the poll unwind path.

The verifier checks eight existing owners against .text hashes and
decodes each PC-relative FDE start, extent and CIE reference at the
indexed address. For RE-002-i3929-harness-same-extent-census record
1253 it reads the unlinked hft2 body, checks both hashes and recomputes
the differences. Of 297 bytes, 271 agree raw. All 269 bytes outside
seven four-byte fields agree. The other two equal bytes are inside the
call displacement at +72. No target operands are inserted.

| Field offset | Target resolution |
| --- | --- |
| 22 PC32 | 0x644ca90 via LEA, also reached from clone 0x2b92bf0 |
| 72 PLT32 | Tokio Rx::recv 0x2cce230 |
| 124, 183 GOTPCREL | 0x64df508 GLOB_DAT memcpy, direct through GOT then loaded into R13 for two copies |
| 244 PLT32 | Envelope drop 0x2c8fcf0 after storing 2 in the temporary |
| 287 PLT32 | 0x63f0a50 through JUMP_SLOT 0x64ee178 to _Unwind_Resume |
| 293 GOTPCREL | 0x64df4c0 RELATIVE to panic_in_cleanup 0x1680cab |

These are target destinations. The retained source record has relocation
kinds, widths and addends without symbol identities. Neither identical
link placement nor a fully resolved source object is established.

## Observed control flow and source interpretation

* RSP holds the table and null data. RDX points to RSP+16 whose first
  word points back to RSP. The poll result starts at RSP+48. Rx saves
  the Context in R13. Calls at 0x2cce2ec and 0x2cce324 both reach
  list::Rx::pop at 0x2ccf590. On the first tag 4 path, RSI is loaded
  from [R13] and RDI is channel base +256. The intervening call at
  0x2cce30f goes via 0x64e0518 to 0x5ce91b0.
* There the state word at receiver +16 is compared and exchanged
  from 0 to 1. Prior state 0 calls slot 0 and stores the returned pair.
  Prior state 2 calls slot +16. For this input the four RELATIVE
  entries select the self-referencing clone and three copies of the
  same ret address 0x2b92c00. Thus registration can install a no-op
  clone before the second pop. This matches tokio-1.53.1
  src/sync/mpsc/chan.rs lines 300–337 and src/sync/task/atomic_waker.rs
  register_by_ref. No scheduling outcome or concurrent execution claimed.
* Rx writes 3 or 4 at result +272 on separate exits. Interpreting these
  as Ready(None) and Pending fits the two pop tests and the post-retry
  closure check. Hyper reads RSP+320, drops via slot +24 at 0x2ccd3b3
  for 4 or 0x2ccd3e1 otherwise, and collapses 4 and 3 to output tag 2.
  The payload path copies 288 bytes to the output and resets the
  temporary tag before drop. This fits the nested Option and take in
  Hyper dispatch. A locally cached public hyper 0.14.29 dispatch.rs
  also uses inner.recv().now_or_never() here, as a semantic comparison
  only. The actual retained hft2 harness pins hyper 0.14.16, tokio
  1.53.1, futures-util 0.3.31 and futures-task 0.3.34.
* FDE 0x1197564 points to LSDA 0x276f7c. Its ULEB call-site range
  [61,76) covers the recv call and selects cleanup +268 (0x2ccd45c).
  This path drops via the same stack pair at 0x2ccd468 then resumes.
  Range [280,283) covers that indirect drop and selects +291 with
  action 1, the panic_in_cleanup call. This describes encoded edges,
  not an observed panic. The no-op drop itself just returns.

## Source and limits

The net-utils peer-stream feature uses futures_util::{StreamExt,
stream::unfold} in src/tcp/peer.rs. The locked offline inverse tree
shows no features enabled on either futures-util or futures-task in
that build. The relevant public consumer is futures-util's
src/future/future/mod.rs now_or_never via src/task/mod.rs. The local
peer implementation does not establish production Hyper usage.

All 14 files at src/net-utils/vendor/futures-task-0.3.34 matched the
cached public crate under the hft2 lock checksum, including the manifest,
MIT/Apache-2.0 licenses and VCS metadata naming
705e6b5c0f06535b1aac1cb1989a172b3d45be8c. No local edits found.
The verifier always checks the sorted relative filename, NUL and binary
SHA-256 concatenation digest and repeats archive comparison when present
in the default Cargo cache. No downloads. The inventory, build provenance
and ELF lack a futures-task literal. The ELF contains z_vendor/futures-util
and z_forks/hyper-fork paths. Record 1253 has no location to bind a fork.

Direct compilation of the vendored library with no features, alloc,
and std+alloc produced identical two bodies and relocation graphs.
This interface cannot select among those configurations. The patch
version, possible private edits elsewhere, target lock and exact flags
remain unknown. No elimination of 0.3.31–0.3.33 is implied.

## Replay from repository root

Requires the pinned artifact, existing FDE index and catalogue, Python
3.11+, Capstone 5.0.7, pyelftools 0.32 and rustc 1.95.0 (59807616e).
The verifier uses rustc --edition 2018 -O --emit=obj for x86_64 Linux
and cargo tree only. The two negative controls redirect the parsed drop
relocation to clone and shift the actual LSDA landing pad by one byte
in memory. Both must fail independently of the ELF digest.

```sh
P=research/work-items/RE-002-node115-local23-futures-task-proof
python3 "$P/verify.py" > work/local23-replay.log
cmp "$P/offline.log" work/local23-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Preflight make doctor and make verify passed on the base. Packet checks
only after the addition. Full integration suite deferred to reviewer.
