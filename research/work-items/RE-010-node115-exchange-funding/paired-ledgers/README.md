# RE-010 #3919 exchange paired funding limits

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base f15bb96392e4b2157bcacef84b30ecf0a19c96e3. MIT. From repository root

    d=research/work-items/RE-010-node115-exchange-funding/paired-ledgers
    bash "$d/run.sh" >work/paired.log
    diff -u "$d/offline.log" work/paired.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The standalone read/reset distributor required equal counts.
The exchange wrapper already used a minimum. The new distribute_to pairs
mutable ledgers with samples and reports both mismatch calls in order,
including the empty prefix. Only paired metadata is needed. The original
entry point retains its contracts.

ELF VA 0x2bdf8f0 FDE contains both comparisons of owner +0x3ad0 and
+0x7d0. On unequal counts 0x2bdfbd4 and 0x2bdfe09 use slot 0x64e4ea8
with edi=5 and rsi=0x648b978. Each reloads both lengths and uses unsigned
cmovb. Assume diagnostics return with unchanged lengths. Their meaning
and effects are outside this projection. check.py varies both counts in
the tree-distribution fixture with seven first reads and four second
reads. It checks the two phases separately around the map move. The
evaluator keeps physical storage for both rows even at count zero.

Test results: 14/14 streams match each profile. Columns are sample count,
ledger count, stop (paired count means success), diagnostic phases,
then settlement indices with seven rate words each and all ten lengths.
Changing either cmovb to cmova adds reads or settlement. Both diagnostic
level mutations fail. Three crate tests pass per profile. A separate Rust
overflow check excludes settlement. Prior 27 and 18 cases replayed with
only the library hash changed.

Runtime logs: offline.log contains versions, exact hashes, selected
instructions, raw streams and controls. Parent helper, insertion and
release contracts apply. Static only. No native execution, normalization,
compiled identity, registration or gate proposed. Next follow the moved
map into signed payment writes and record cleanup.
