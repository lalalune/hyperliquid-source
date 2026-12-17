# RE-008 #3926 · Primary timer expiry and retained timeout certificates

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Focused test base d5a97f007170832b2148f79dd70f474800a91817.
Full suite repeated on 42021d2d4bcf51bbbe8d3cd0aeb51387bdd7c08d plus patch. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: RoundState previously had a standalone counter calculation
and an amplification path. The new expiry method applies the event clock,
counter, broadcasts and successful timer rearm to the same state.
[static.log](static.log) contains selected ELF VA bytes, FDE rows, hashes
and tool versions. Table entry 2 at 0x6160f0 adds 0x27f3912 to 0x6160e8,
selecting 0x2e099fa after the clock stores at 0x2e0992b and 0x2e09963.
The saturating increment precedes two independent calls to 0x2e154e0.
A clear +0x8d0 permits the first. The unsigned comparison at 0x2e09a3a
permits the second whenever the updated count exceeds one. Each call sets
+0x8d0 and appends tag base+2, then clones +0x838 and appends base+3
unless its first word equals base+1 (base 2^63). These represent a local
timeout and the retained TC in the existing round model. The reset call
precedes the +0xaa0 enable store at 0x2e09aca.

Test results: [before.log](before.log) records E0599 on base plus tests.
Using `else if` for the repeat loses a message in [mutant.log](mutant.log).
[after.log](after.log) passes both tests with independent checks. They cover
all 99 returning rows from the parent byte interpreter, including saturation,
and a weighted amplification followed by two expiries. Fixture columns
voted and second represent +0x8d0 and TC presence. [crate.log](crate.log)
retains the suite summaries (147 passed). Vendor cfg warnings omitted.

Runtime logs: Offline extracts above, cargo and rustc stable 1.97.1.
From the repository root:

```sh
(cd research/work-items/RE-008-consensus-timeout-flow-115 && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -s --start-address=0x6160f0 --stop-address=0x6160f4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2e07000 --stop-address=0x2e22000 artifacts/node/115/hl-node >work/w7tc-state
export CARGO_TARGET_DIR="$PWD/work/w7tc/target"
cargo +stable test --locked --offline --manifest-path src/node115-consensus/Cargo.toml --test timeout_ingress primary_expiry
cargo +stable test --locked --offline --manifest-path src/node115-consensus/Cargo.toml
```

Scope ends at logical queue entries and assumes successful scheduling.
Deadline overflow and panic cases, signing, filtering, scheduler integration
and actual transmission remain outside this transition. Next validate
the deadline calculation against the remaining panic rows. No captured
execution, byte comparison, masks or gate claim.
