# RE-008 #3928 Snapshot activation through the linked signer check

Staking. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6428e2bff3904ef669b0c43724114ee095fc092c. MIT synthetic Rust
driver. Dependencies retain upstream licenses.

## Evidence

Change types: non-ui

Proof of change: active-round-pair compared two rlibs against the ELF.
This experiment links their shared types and both consumers into one
executable, adding a safe Address constructor. It checks all four complete
functions again after linking, and runs the independent Rust only.
No captured execution, node input or real validator data.

Test results: from repository root, rustc 1.95.0, Python 3.12.3,
pyelftools 0.33 and Capstone 5. The sibling preparation supplies the
locked tikv-jemalloc-sys static allocator for the writer.

~~~bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/prepare.sh"
p=$d/active-round-execution
python3 -B "$p/check.py" >work/i3928/execution.log
cmp "$p/offline.log" work/i3928/execution.log
sha256sum -c "$p/MANIFEST.sha256"
~~~

Runtime logs: offline.log records local allocator hash, exact Rust
commands, object and linked hex, field destinations and failures.
Measured with the already prepared offline dependency tree. Absolute
link addresses and allocator hash can vary with the build environment.
The sibling replay checks two builds, actual FDE ranges, target digest
and byte controls before the executable check.

## Results and limitations

The driver has nine signer and three writer indirect calls through
RELATIVE slots 0xd3a20 and 0xd3a18. These resolve to local ELF VAs
0x3a170 and 0x3a8e0. Reader fields +190 and +580 directly call the
compared search and iterator at 0x3a4c0 and 0x3a5e0. The four complete
bodies correspond to #115 VAs 0x36c8430, 0x36cab90, 0x4551810 and
0x37c5530. Object raw equality 3121/3238. Replacing only the 33 recorded
four-byte PC-relative fields with target placements in memory yields
3238/3238 for both object and linked comparisons. No code is patched
in the executable. This does not validate all other referents.

720 synthetic cases cross both history and validator layouts, five
counts, three force bytes, four rounds and three time inputs. When next
is seven and round is nine, activation selects seven while insertion
uses nine. Replacing seven itself changes its signer set. Advancing
the live value leaves history intact. Sixteen more cases force pruning
after 1002 rows. The active key stops pruning even above 1000 entries.
Three separate rebuilt mutants fail assertions for reading next,
pruning at equality and activating the supplied round.

The expectations are grounded in the paired full-function comparison.
The harness exercises synthetic map contracts and an opaque error
destructor. It cannot establish native helper identity, original types,
runtime equivalence or the reachability of every supplied state.
No new registry window or gate. Next compare the linked history insert
callee against 0x3cdad90, including growth and conversion behavior.
