# RE-002 · #11388 · Who drops the Hyper client when pool insertion unwinds?

Foundation / vendored-crates, Linux x86-64 node #115, ELF VAs with exclusive ends.
Target `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c4db87ea0eec8e557ab3191dcd55b63777366089`. Static source attribution and
unwind analysis. The caller keeps the client through key cloning and transfers
it at the call to `put`. The same landing pad handles failures **before and after**
that transfer. The saved flag distinguishes them.

## Evidence

Change types: non-ui

Test results: [Offline replay](offline.log) checked 15 exact FDEs, six retained compiler
bodies, 55 rejected controls and deterministic [raw records](records.json).
The [old audit](../RE-002-i3929-zforks-closure-and-license-audit/zforks_audit.json)
listed 64 Hyper gaps. The base and the local main snapshots in the log have
51 exact registry spans among those 64. Neither frame below has any intersecting
window. This is a start/end check only. Repository-wide checks belong to the coordinator.

Proof of change: The [Map packet](../RE-002-node115-part-vendored-crates-13-hyper-client-map/)
left the masked destinations open. The [executor packet](../RE-002-hyper-executor-spawn/)
recorded a named edge. This replay follows those edges through the unregistered
destructor, its exception paths and the pool's executor choice.

Runtime logs: [offline.log](offline.log) records the checks and source hashes.
No target, probe, chain or network execution. No registry or gate changes.

### Observed caller and field boundaries

* `0x2aa47e0` has a PLT32 field at +126 for
  `drop_in_place<Pooled<PoolClient<Body>>>`. Its jump at `0x2aa485d`
  resolves to `0x2a9a390..0x2a9a9d0` (1,600 bytes, FDE `0x117193c`).
  Map calls at `0x2b77881`, `0x2b778c6` and `0x2b778da` reach the same VA.
* The RELATIVE pair at `0x6449200` gives drop `0x2ab3ea0` and method
  `0x2b73810`, size 112, alignment 8. The guard jumps to the destructor
  when byte +0x68 differs from 2. The method calls it at `0x2b7386e`
  then writes 2 there. Inside the destructor, +0x59 is separately taken and
  set to 2. An old 2 bypasses the client and goes to key cleanup at +0x448.
* For a present client the code copies the value from +0x30. At +0x5c it
  reads the first pointer's word at +0x10. For original byte +0x40 equal
  to 2 it requires word != 3, otherwise word == 1. Failure branches to
  +0x430, dropping the saved value. The weak pool pointer is at +0x60.
  The two compare-exchanges at `0x2a9a453` and `0x2a9a46a` target the
  strong count and the lock. The no-upgrade branch skips tracing for tag 2.
  The trace failure Location at `0x644a900` resolves via `0x43ca85` to
  `z_forks/hyper-fork/src/client/pool.rs:538:17`.

### Ownership at the call

LSDA `0x256ef8` yields 21 call-site rows. Offsets below are relative to
`0x2a9a390`. The verifier follows each primary cleanup through both outcomes
of the strong decrement, assuming returning helpers preserve r15.

| Call VA | Inferred operation | Landing pad | r15b at +0x5fe | Saved client drop at +0x608 |
| --- | --- | --- | --- | --- |
| 0x2a9a6c0 | allocate scheme copy | +0x581 | 1 | yes |
| 0x2a9a6e2 | clone scheme data | +0x547 | 1 | yes |
| 0x2a9a727 | clone authority data | +0x55f | 1 | yes |
| 0x2a9a763 | insert into pool | +0x581 | 0 | skipped |

The caller sets r15b to 1 before the allocation call. The two indirect-call pads set it
after cleaning partial state. At +0x3be the caller clears r15d before
passing the cloned key, moved 48-byte client and pool reference. All four
paths call `0x2aa4130` to release the guard. The later +0x60d test checks
the original slot again. Its sentinel normally skips the +0x616 drop.
All four client-drop calls resolve to `0x2ac2e60`. The separate licensed
destructor peer has the same shared-pad pattern at +0x4ed.

### Source inference and comparison limits

The MIT Hyper 0.14.16 source at `41dee4a79bd5068c0c19edb34746b87a6a87c09b`
supports this reading through `client/pool.rs` lines 524–543 and
`client/client.rs` lines 686–722. Following `conn.rs` and `dispatch.rs`
to MIT want 0.3.2 (lines 150, 152, 263, 306) explains the two tests as
HTTP/1 wanting and HTTP/2 still open respectively. Exact private revisions,
source field order and indirect clone implementations remain inferred.

* [Drop glue](../RE-002-node115-harness-rematch-05/) at `0x16b6980` is 243
  bytes and calls the [1,335-byte Drop method](../RE-002-i3929-hyper-fork-tracing-log-census/)
  at `0x171f2a0`. The 1,600-byte frame contains both kinds of work inline.
  Records preserve three equal instruction runs and the two unequal branch
  displacements in the extended 45-byte cleanup comparison.
* Insertion reaches `0x2b0b1c0..0x2b0cc49` (6,793 bytes). Eight pool Locations
  include lines 335 and 420. The [5,618-byte put peer](../RE-002-node115-hyper-fork-vendored-lock/)
  calls `Exec::execute` at `0x171e817`. Here the boxed arm allocates 48 bytes,
  passes vtable `0x64491e0` at `0x2b0c41b` and calls through `[r15+0x18]`.
  That table pairs `0x2a9bad0` with [IdleTask poll](../RE-002-i3929-hyper-fork-tls-tracing-log-census/)
  `0x2b66ed0`. The peer executor instead passes `0x640e0e8` with poll
  `0x1723760`. This supports inlining of executor dispatch. It explains
  one structural difference, leaving the full size delta unresolved.

**0/2 newly qualified.** No aligned comparison across unequal extents and
no credit for the peer runs. The six existing object replays exclude only
four-byte PC32, PLT32 and GOTPCREL fields from the named records.
Redirecting the +126 field alone passes the mask and fails the edge check.
Other controls cover shortened and shifted bounds, missing fields, altered
instructions, wrong pads, exclusive ends and exchanged vtables.

## Reproduce

Run from repository root with Python 3.14.10 and Capstone 5.0.7. The default
check reads pinned inputs and retained build evidence. The source check
reads the two locked archives from the offline Cargo cache. The optional
historical registry arguments in the log require those local Git objects.

```sh
p=research/work-items/RE-002-node115-i11388-pair-a
w=work/i11388-pair-a
mkdir -p "$w"
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$w/replay.json"
cmp "$w/replay.json" "$p/records.json"
python3 -B "$p/verify.py" --sources
python3 -B "$p/verify.py" --registry
```

This replay uses the retained compiler outputs. Full CFI, indirect dispatch,
callee, linkage and private fork identity remain open. Next test a licensed consumer partition that inlines
both Pooled drop and executor dispatch, comparing its two complete symbols
and the unwind paths above.
