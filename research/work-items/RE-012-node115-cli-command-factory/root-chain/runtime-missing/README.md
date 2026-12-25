# RE-012 #3927 missing chain versus a child error

Node-runtime, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c53478e55858003b6737d4f6092f7fc6c016725d. Independent MIT Rust
in src/node-runtime/src/cli.rs and tests/missing_root_chain.rs.

## Evidence

Change types: non-ui

Proof of change: the runtime checked for an absent chain before dispatch.
For a selected command the existing validate_chains now handles absence
after child validation. A successful child still requires a chain. Parsing
has no command effects. No captured execution.

target.log records linked VAs and bytes. Root chain registration has word
0x425 (required bit 1 as in parent root-chain and pending-child). The
parser calls its own FDE at 0x1633e56. At 0x1633e6d the non-MIN64 path
copies the child result including the first word stored at 0x163459f.
A Capstone walk follows both conditional successors to the only normal
return 0x1634bf6. Across 44 instructions no path visits 0x16343d1
and none of four immediate or relocated calls resolves to 0x164df60.
Starting on the opposite branch instead reaches that validation site.
This is intraprocedural reachability with returning calls. Callee internals,
unwind paths, arbitrary parser settings and layout identity remain open.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, debug rustc/Cargo 1.95.0.
From repository root on base with the new test and then with the fix:

    p=research/work-items/RE-012-node115-cli-command-factory/root-chain/runtime-missing
    python3 -B "$p/trace.py" | diff - "$p/target.log"
    bash "$p/test.sh" >work/chain-check 2>&1
    diff -U0 --label original --label offline src/node-runtime/Cargo.lock work/root3927src/node-runtime/Cargo.lock

Runtime logs: locked.log preserves the initial failure with cargo test
--offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir
work/runtime --test child_scope --test profile_occurrences --test
missing_root_chain -- --test-threads=1 --nocapture. Offline resolution
in work/ added the restart-delay dependency on restart-threshold only
(lock.diff). pre.log and post.log omit compiler chatter and trailing spaces.

Test results: 8/24 mismatches on the base, 0/24 after the change with
absent, invalid and valid chain prefixes. Three successful commands also
checked with and without the chain. All six focused tests passed.
Error strings identify local outcomes. No target wording, full byte match,
registration or gate claimed. Next trace pending root long options when
another root option interrupts the value.
