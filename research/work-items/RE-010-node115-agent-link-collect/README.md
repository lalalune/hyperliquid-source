# RE-010 node 115 agent-link collection pass 0x3d973d0 matches (issue 3914)

Target: node 115 (a6e2897c...5301). Static analysis only; the node ELF is never run.

## Result

0x3d973d0..0x3d97647 (complete FDE, 631 B): the rebuild is equal at all 615 non-relocation bytes. The 4 relocation
fields have checked destinations: get_index_of 0x4716520 (call boundary only), memcmp import twice, and
BTreeMap insert 0x3900b00 (call boundary only). It is built twice and the builds must be identical. Every non-masked
target byte is flipped once (stride 7) and must fail. 1 new window: node115-i3914-agent-link-collect-3d973d0 in
research/byte-windows/fp-l1-shared.json (631 B).

Attribution: the function is the std Vec::retain_mut instance for IndexMap<Address, Address> (agent_to_user),
with the first-party closure inlined. Most bytes are the closure (key lookup, two BTreeSet searches, pair insert).
It is registered as l1-shared first-party, like the orderbook Vec::retain windows. Reviewers may reclassify it.

## Observations

- Caller chain: agent maintenance 0x3be7fc0 -> IndexMap::retain 0x3ed39c0 on tracker+0x90 -> 0x3d973d0. The closure
  is {&&ctx, &mut out}. ctx = (users, &set1, &set2), where set1 and set2 are the BTreeSet<Address> outputs of the main
  and agents passes.
- Buckets are 48 B: hash, agent address (+8), user address (+0x1c).
- For each entry: if users.get_index_of(user) is None, or agent is in set1, or agent is in set2, then the 40-byte
  (agent, user) pair is inserted into out. The retain loop never removes: the closure always returns true, and
  LLVM folded the delete path away.

## Inferences (not proven)

- Names (collect_links, Gone, hit, agent_to_user) are inferred. The source shape that reproduces the bytes is
  gone.hit(agent, user).then_some((*agent, *user)) with hit taking self: &&Gone, and true returned unconditionally.
  The node source may differ (any spelling that lowers identically).
- The always-true closure means agent_to_user rows are not removed in this pass. The parent later consumes out
  (BTree IntoIter, 40-byte keys).

## Replay

    python3 -B research/work-items/RE-010-node115-agent-link-collect/verify.py

The probe (probe/, rustc 1.95.0, ThinLTO, overflow checks, vendored indexmap 2.7.1 / chrono 0.4.38) also holds the
agents and nonce passes from RE-010-node115-agent-prune-retain. With them, BTreeMap::insert stays out of line as in
the target. The probe has three retain_mut instances, and the verifier requires exactly one to match.
The probe binary (not the node) runs its own behavior asserts. offline.log has the source-spelling sweep.

### #3914 · Fresh links with a different raw byte count

A third fresh layout exposed a limit in the archived replay. Byte 590 in
the linked probe now happens to match the target, changing the raw result
from 616 to 617. All 615 bytes outside the four operands agree in both
layouts. The saved report and body are unchanged.

For a new link the verifier reads the actual .rela.text symbols, kinds and
addends from both probe ELFs. Both indirect calls must use the same memcmp
import. The direct calls must resolve to the named, uniquely indexed
123-byte index_of and 335-byte BTreeMap insert functions. Their probe
instruction fingerprints exclude only their two recorded rel32 fields
each. These checks identify the probe's callees and leave native helper
equivalence open. Both the archived and fresh comparisons are recomputed
against the pinned #115 body. A byte string alone still requires one of the
historical hashes.

Run `python3 -B relocation-replay/fresh.py` here for real linked operand
and callee corruption controls. The offline results are in
`relocation-replay/fresh.log`.
