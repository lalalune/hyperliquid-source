# RE-005 #3912 action-wire profile iterator across two levels

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base ec663f41242e242cc8d37fbf02726008c195c767. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs at tested SHA-256
f134c39d9c6586eafa644879adf198517b7cc9a07cd09376587859b56abc4ed8.

## Evidence

Change types: non-ui

Proof of change: validator-profile-interior established a single root key.
Here the 0x220b6bd call into ELF VA [0x238cb30,0x238cd55) crosses two
root keys and fifteen lower separators. offline.log records raw instructions
(text file offset VA minus 4096), FDE hashes and observed register triples
at 0x238cc5b across static replays, including discovery retries. RSI counts
climbs via 0x238cc40. EAX holds the child index read at 0x238cc43.
At the final edge 0x238cc54 repeats the climb. RDX then identifies the
ancestor with a pending key. For both depth-two events the ancestor is
the root and EAX is respectively zero and one. The indexed next edge at
+0x228+8*i followed by +0x220 takes traversal to the new leftmost leaf.
The 48*i returned key offset follows from 0x238cd01 through 0x238cd09.

Runtime logs: synthetic 640-byte slots hold one root, three internal
nodes and eighteen leaves. In-order keys 1 through 107 include root
profiles 36 and 72. Both records contain dc006b. The initial attempt
used the default simulated heap starting at input +0xf00 inside the
14080-byte snapshot and unexpectedly reached 0x1689495 with small keys.
The replay reserves 0x4000 bytes from the input base before allocations.
No shared interpreter edits or captured execution. Scalar hex mode.

Test results: offline.log retains direct bytes and delayed hashes for
0xa4 map and 0xb4 array, both delayed writers agreeing. All 4 Rust
outputs matched, 26 adapter controls rejected, all 17 distinct separator
selections observed. tests.log records 80 passes per profile, paths
redacted. The added Rust regression checks the full sequence with zero
address payloads, final epoch and four damaged edge or backlink cases.

## Reproduce

From repository root with versions in offline.log, existing Cargo.lock,
sibling validator-profile-leaves and account-vault-records probe
(rustc --edition=2021 -O).

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-profile-multilevel
    python3 "$p/compare.py" >work/multilevel.log
    cmp "$p/offline.log" work/multilevel.log
    s=src/node115-signed-action-four-field
    cargo test --locked --offline --manifest-path "$s/Cargo.toml"
    cargo test --release --locked --offline --manifest-path "$s/Cargo.toml"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

No compiled comparisons or masks, registration, gate, helper/relocation
closure or malformed native behavior claimed. Next check a full internal
node's twelfth edge and final separator at slot ten.
