# RE-010 #3925 · Vault ledger full-leaf promotion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2bd98a268642865c6ccda5cd5cdc7fa1306d5541. Component vaults, MIT.

## Evidence

Change types: non-ui

Proof of change: before.txt shows the prior probe stopping on None at
the first full root. Movement::insert_membership in
src/node115-vault-weight-update/membership.rs now splits the leaf,
promotes an existing separator and either grows a root or inserts into
a nonfull parent. The logical ledger remains independent.

Runtime logs: target.txt gives ELF VA ranges inside 0x3506430..0x3506dca.
See ../leaf-write/target.txt for both ledger calls, wrapper, imports and
return. The branch at 0x3506455 selects the full path. From 0x35064d3
the observed zero-based old separator indices for gaps 0–4, 5, 6, 7–11
are 4, 5, 5, 6 respectively. Gap 5 appends left and 6 prepends right.
The allocation at 0x3506537 requests 232 bytes. The suffix copy at
0x35065ba leaves stale bytes in the old leaf. A null parent leads to
0x35069ff and the 328-byte allocation at 0x3506a28. Otherwise a count
below eleven branches to 0x3506ae5. Calls at 0x3506b2c and 0x3506b60
move keys and edges separately. The stores from 0x3506bd0 repair child
parent pointers and indices, including the shifted siblings.

Test results: results.txt records both profiles, 26 Rust tests each,
including insufficient storage and repeated lookup after root growth.
672 static cases per profile cover both writers, every gap and every
child position under 1, 3, 9 and 10 separators plus root splits. Compare
the entire context prefix and all supplied nodes including inactive
bytes and allocation buffers, plus length-change flag. All 1,939,488
bytes agreed per profile. Mutating the first pivot changed 280 outputs.
Redirecting the scalar backlink index store changed 528. regression.txt
records both reruns of the earlier 244 cases. The shared catalogue check
still fails at tools/byte_progress.py:189 as in ../leaf-write/catalogue.txt.

## Reproduce

From repository root with the authenticated FDE index, default linker.
The optional baseline command requires the base revision locally and is
expected to fail. Run the comparison commands afterward.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
bash "$d/leaf-split/baseline.sh"
bash "$d/leaf-split/target.sh" | diff "$d/leaf-split/target.txt" -
bash "$d/leaf-write/check.sh" "$d/leaf-split"
bash "$d/leaf-write/check.sh"
~~~

Same static interpreter, hooks and synthetic occupied-row assumptions as
leaf-write. The Rust storage checks are adapter behavior. No target
allocation failure, unwind, full-parent propagation, compiled comparison,
relocation masks, registration or gate claim. Next follow 0x35066db through
the internal split and compare all relocated child backlinks.
