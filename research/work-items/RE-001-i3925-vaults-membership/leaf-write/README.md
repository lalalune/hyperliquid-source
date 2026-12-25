# RE-010 #3925 · Vault ledger membership writes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2fbe341173b161355d9992ac3e058aefd1ae8ff1, vaults, MIT.

## Evidence

Change types: non-ui

Proof of change: before.log records E0599 compiling the probe against the
base debug library. Movement::membership_site stopped at the insertion
arguments. Movement::insert_membership in src/node115-vault-weight-update
now mutates the detached tree on occupied-row credit and debit. The existing
logical balance model remains separate.

Runtime logs: target.txt includes FDE bounds and ELF VA bytes. Both
0x44730a3 and 0x447dd43 call 0x3708fc0. With no leaf, 0x370902f requests
232 bytes, clears parent, count and height and installs the root. With a
leaf, 0x3709013 calls 0x3506430. Below eleven keys, 0x3506496 moves the
suffix by one 20-byte stride unless appending. The dword and vector stores
precede the count store at 0x35064c3. Both insert paths increment the
ledger length at +0x138 via 0x3709089. Present keys skip insertion.

Test results: results.txt records 25 crate tests and 244 synthetic cases
per profile. Compare all 320 context bytes, each 232-byte leaf including
unused bytes, and length-change flag. Both writers cover absent roots and
all gaps and duplicates at counts zero through ten. The key varies in the
last byte. Redirecting the length increment to height changed 134 outputs.
Moving the last dword store one byte earlier changed 132. Mutations affect
only the interpreter. See catalogue.txt for the unrelated registry failure.

## Reproduce

From repo root with the authenticated FDE index (make fde-index), run
the following. For the base failure use the same debug build and rustc
command in check.sh with base source and this probe.

~~~bash
p=research/work-items/RE-001-i3925-vaults-membership/leaf-write
bash "$p/target.sh" | diff "$p/target.txt" -
bash "$p/check.sh"
~~~

Static interpretation via tools/risk_position_update115.py from both
writer entries through normal return, including 0x4717ed0. Hook hash,
occupied probe, allocator, memcmp and memory copies. Synthetic addresses,
valid sorted trees and successful allocation assumed. Hash lookup, helper
return handles, unwind, real-state reachability and compiled identity
remain unverified. No normalization, registrations or gate changes.
Next trace full leaf promotion through parent repair.
