# RE-010 #3925 vaults — both availability reads through split settlement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base a468a2538da756b9d51b216bfc40b37a65492347.

## Evidence

Change types: non-ui

Proof of change: the packed split accepted two amount views and a
separately supplied infallible balance callback. In src/vaults/src/split.rs
and split/live.rs settle_live_split uses one BaseLedger for owner and child
equity, both fallible availability reads, debit, positive-delta prepass and
credits. One reporter observes the nested calls. A failed initial equity
read or failed capacity conversion prevents membership and row writes.

Runtime logs: offline.log records target VA bytes and FDE checks. Starting
in [0x44af2f0,0x44b04b6), replay the split-stops evaluator with its nested
0x44ad9e0 weight body at 0x44afcdd. Route owner reads to the shared-memory
0x44a9430 evaluator, including a signed last multiplier and a tag-one row
excluded only in the availability walk. Child amounts use direct starts
with empty stores. At 0x44af82b and 0x44afb76 check the ledger pointer
and key, then evaluate split-availability on that same logical source.
Read the held amount separately from the reserve. Carry each movement
through base-movements to the next logical row state by key. The bound
calls use separate synthetic memory images and canonical fixture keys.
No captured execution.

Test results: 336/336 per build. Compare stop or five receipt words,
counter, both weight/basis/net triples, three row starts and membership,
and ordered diagnostics. 240 settlements include 60 with two difference
reports. 48 invalid products prevent either availability read. Another 48
stop at division in the first read. Both ring and tree, mode dwords 2 and
258, empty and near-full recipients, and a saturated aggregate are covered.
Fixing both reads at one million changes 228 outputs, caching the first
read changes 60 and dropping the reserve changes 60. tests.log gives the
source digests, build environment and 27 tests in each profile.

## Reproduce at repository root

    set -eo pipefail
    p=research/work-items/RE-001-node115-vault-weight-update
    for mode in '' --release; do
      for action in build test; do
        cargo $action --offline --locked --manifest-path src/vaults/Cargo.toml --target-dir work/vault $mode -q
      done
    done
    for q in split-live split-availability split-base split-arithmetic; do
      case $q in split-live|split-availability) log=offline ;; *) log=after ;; esac
      PYTHONPATH=tools python3 -Bu $p/$q/replay.py | sed 's/ *$//' | diff - $p/$q/$log.log
      sha256sum -c $p/$q/MANIFEST.sha256
    done

Stable inputs, valid stores, initialized defaults and returning diagnostics
assumed. Positive prepasses here follow zero debit. No differing successful
balance rereads, nonzero debit followed by positive prepass, container
identity, unwinding or compiled byte match established. No masks, window
registration or gate requested. Next resolve the lazy branch at 0x44af98d
and its effect on the gap path.
