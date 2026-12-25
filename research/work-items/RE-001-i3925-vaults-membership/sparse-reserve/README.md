# RE-010 #3925 · Vault ledger reserve without index relocation

Vaults, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Working revision 14d534a833698b56c584e9e13c5a01e25bcde84c.

## Evidence

Change types: non-ui

Proof of change: src/node115-vault-weight-update/reserve.rs now provides
rehash_index for one additional entry with zero growth and count below
floor(capacity/2). The prior allocating API stops on the first sparse
fixture (before.txt). Its contract remains unchanged.

Runtime logs: sites.txt selects ELF VAs from ../index-resize/target.txt.
check.sh verifies that entire disassembly, caller slot and FDE record.
The reserve call at 0x3ec8400 reaches [0x3edb5d0,0x3edbd71).
At 0x3edb623 the unsigned comparison selects 0x3edb642 for requested
count at most half capacity. Signed byte compares with zero and OR
turn occupied lanes into pending 128 and tombstones into empty 255.
0x3edb782 copies the control prefix. The ascending scan uses the
cached hash at row+120 and compares wrapped distances from home in
groups of 16 at 0x3edb8cc. Same group retains the index. Otherwise
the empty destination takes a copy leaving a stale word at source,
or a pending destination swaps indices and retries at the same source.
The growth store at 0x3edb9ba subtracts count from capacity.

Test results: results.txt includes tool versions and input hashes.
Both profiles passed 32 tests and 128/128 synthetic ledger and table
comparisons (75360 bytes each, no masks), plus all 152 allocating cases.
Changing either tag shift from 57 to 58 affected 80 or 48 results.
An invalid reverse index leaves detached storage untouched in Rust.
That rejection is an adapter guarantee. Fixtures isolate reserve and
need not represent reachable key distributions.

## Reproduce at repository root

With the FDE index available, use the default linker and run

    p=research/work-items/RE-001-i3925-vaults-membership
    q=$p/sparse-reserve
    bash "$q/check.sh"

For the baseline run bash "$p/index-resize/build.sh" debug on the
working revision with sparse.py overlaid, then PYTHONPATH=tools python3
-B "$q/sparse.py". Static instruction evaluation only, with a copy hook
and packet-local signed lane comparisons at three byte-checked sites.
Only reconstructed Rust executed. No compiled identity, unwind, registry
or gate claim. Next join the sparse return to writer reprobe and append.
