# RE-009 #3910 — Core open scratch on the default-family unwind edge

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and evidence revision 9db3ecb8aeb997a60d0e196669550811521923cf.
All addresses and stack offsets below are hexadecimal ELF VAs and byte offsets.

## Question and result

What does CoreCleanup::DropOpenScratch release? The
[earlier model](../RE-009-node115-part-storage-03-proof/README.md) left
rsp+128 opaque. The no_std child in src/node115-owned-db-open/core-unwind
emits an event before ClearFirstByte and delegates the suffix to its parent.
That adapter and the owned-open compiler probe are research code.
On the specific OpenDefault unwind edge the target calls a map destructor,
but it has no elements or nodes to release. Keep the event for call order.

## Observations

* The verifier decodes four actual FDE starts and extents and the core
  LSDA. In the directory-success fallthrough block 57c6987 and 57c6993
  zero +128 and +138. No direct jump or landing pad enters between the
  first store and the call. At 57c69b4 RDI points to +a0. Seven direct
  stores through the saved result pointer in 5828940 cover at most
  [+a0,+b8), including the movups at 58289ca.
* The action-zero row [57c69a7,57c69b9) enters 57c6fd1. The call at
  57c6fdc passes +128 to 52487b0. Its first word takes the zero arm
  at 52487bf, skipping both other scratch loads. It writes zero tags
  at its own +18 and +38 and zero remaining count at +58.
* The call at 5248811 passes that iterator at +18 to 51df460. The
  count test at 51df475 and tag comparison at 51df523 lead to a zero
  result word at 51df58e. Loads of unspecified iterator payload words
  do not decide these branches. The branch at 524881d bypasses the
  element loop. Both frames return, then 57c6fe1 jumps to 57c6fe6.
  The log records every instruction through the destructor return.
* Against [unplaced compiler bytes](../RE-009-i3910-owned-open/census.json),
  281/2948 bytes differ. The open_raw and BTreeMap drop PLT32 fields
  account for 3 and 4 unequal bytes respectively. No masks or placement
  edits. The earlier 922/938 iterator extent miss remains. Independent
  [map drop](../RE-002-node115-hashbrown-collections-drop-link/linked-comparison.json)
  and [dying_next](../RE-002-node115-l1map-drop-layouts/comparison.json)
  records supply exact linked body hashes for 196 and 938 bytes.
  The helper symbols have different instantiation hashes across probes.

## Inference and limits

The zero first word selects an absent tree root. The zero length is an
additional initialization fact, unnecessary to the observed empty branch.
The middle word need not be initialized. This binds one storage use of
the existing helpers. No new window, registerable membership or gate.
Generic types, unique placement and whether open_raw can actually unwind
remain unknown. Assume normal ABI stack restoration, nonaliasing of the
options and C string with private scratch, and no out-of-contract writes
by external calls. The verifier follows this one path with abstract stack
offsets and unknowns. It does not analyze arbitrary indirect entry,
nested failures or nonempty trees. A next check is the ownership transfer
on the ordinary return edge.

## Evidence

Change types: non-ui

Test results: On the base above make doctor passed. make verify failed
independently in verify_packets on ../../../src/exchange/src/perp_trade_limits.rs
(digest mismatch), also seen before edits on 7d2f6c337a. Full suite and
integration checks deferred to reviewer. Python 3.12.3, Capstone 5.0.7
x86-64 Intel detail mode, pyelftools 0.32. No compilation or node execution.

Proof of change: Packet-only README, static verifier, raw output and
relative manifest. Three one-bit corruptions reject altered initialization
or scratch pointer. A fourth changes the iterator result and reaches the
nonempty arm. Controls modify private input buffers only. An initial
access-flag filter missed movups, so the final check examines explicit
destination operands. The nonempty control stops at the first divergence
before the unsupported GOT load.

Runtime logs: [offline.log](offline.log). Replay from repository root.

```sh
set -e
p=research/work-items/RE-009-node115-nested-storage-046-proof
python3 "$p/verify.py" > work/046-replay.log
cmp "$p/offline.log" work/046-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
