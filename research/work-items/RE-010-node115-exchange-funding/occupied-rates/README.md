# RE-010 #3919 exchange funding occupied tree writes

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision fdf24a296b1713a6de2e1370aa7ab1e86b9cc3e8.
MIT harness using root-growth and independently authored L1Map with Rust std
under upstream terms. Only authored code runs natively.

## Reproduce

At repository root with rustc 1.95.0, Python 3.12.3 and GNU binutils 2.42

    p=research/work-items/RE-010-node115-exchange-funding/occupied-rates
    bash "$p/run.sh" > work/occupied.log
    diff -u "$p/offline.log" work/occupied.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The root-growth comparison ended after a vacant insert.
For each of its 12 trees copy only the four header words to rsp+0x60,
set rbx to each existing key and supply raw bits at rsp+0x30. Interpret
ELF VA 0x2bdfca0 through the actual call at 0x2bdfcb1 and return to
0x2bdfcb6. Observe the unsigned scan at 0x2dc16ca, descent at 0x2dc16f9
and hit at 0x2dc1703. The latter subtracts the negative scan offset
from the node pointer, loads the prior value to xmm0 and stores the
incoming bits from xmm1, returning eax=1 without another call. The
following caller comparison uses the loop index. Return bits are checked
as callee behavior. No claim that the loop requires duplicates.

Test results: Both Rust builds matched 5,184 replacements across 4,752
leaf, 396 intermediate and 36 root hits. Each pass replaces every key,
first with signaling NaN bits, then negative and positive subnormals
carrying the key. Initial values include negative zero and quiet NaNs.
Each update preserved the stack map header and the modeled heap through
the final allocation stride outside the selected eight bytes. Settlement
readback from 0x4205517 agreed on value and all 51,153 comparisons with
the target insert and Rust insert. Mutations to the option tag, store
source and prior load destination failed distinct checks. Base make
verify and make catalogue-check passed.

Runtime logs: [offline.log](offline.log) records FDE bounds, focused
bytes, input hashes, per-tree heap hashes and comparison stream digest.
Stack setup, key selection and settlement entry registers are contracted.
Tree construction inherits root-growth allocator and copy contracts.
No compiled comparison, masks, registration or acceptance gate requested.
Next trace the moved map header through the settlement call into actual
per-user lookup for a tree taller than one.
