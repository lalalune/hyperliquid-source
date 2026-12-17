# RE-008 · Replaying the #115 signing references after writer placement

Issue #3929, consensus. Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main 13b0e01d0 includes the writer registrations from 536c26091.
The candidate in #11149 is aa3f809232a9bc21b84802f8733004e7b913e34c.
All addresses below are ELF virtual addresses before PIE loading.

## Evidence

Change types: non-ui

Proof of change: the original reference replay used the current helper
bodies to reproduce a frozen 300-row snapshot. Four 18-byte-short
candidates at 0x51ff790, 0x542d2c0, 0x5200190 and 0x542d860 have been
replaced with full-length writers. Another 49 helpers have changed
source hashes. The candidate's handling of eight Wave 20 dependencies
alone still raised `ValueError: helpers.tsv` on main.

The [index](../helper-sources.json) locates the historical objects for
those 49 helpers. Each row gives the start VA, archive relative to
research/work-items, encoding, byte offset, original evidence and path
to its relocation list. Entries derive from 043140db1 except 0x57f54e0
from aa3f80923. The replay checks current coverage, then compares the
original sections with their own relocation lists and frozen source
digests. It recovers the four unequal lengths from the original build.
The negative rows remain in helpers.tsv with SHA-256
`9a863b327651b903653312a203031f3ae307fae20c95b942c6221bd70bba5ab6`.

Test results: the [independent replay](../../../../tests/test_consensus_timed_writers_115.py)
checks twelve whole FDEs from the queue, ordered trees and timed map
against the original Rust sections. All 7,268 bytes match after applying
66 four-byte PC-relative fields with addend -4. Before placement, 7,034
bytes agree and no body is raw-equal. Changing each destination by one
and flipping each first opcode separately produces 78 disagreements.

Runtime logs: [offline.log](offline.log) includes the commands from the
repository root, Python 3.12.3 and rustc 1.95.0. Only Rust probes ran.
No target execution, gate change or new registry credit. The three
unequal certificate map writers remain open. Next isolate their limb
calls before comparing complete encoders again.
