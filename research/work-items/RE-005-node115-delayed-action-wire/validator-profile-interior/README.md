# RE-005 #3912 action-wire validator profile internal nodes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 231205855339ad1f149272b78a0725f0619adcdf. Independent MIT Rust in
src/node115-signed-action-four-field/src/delayed.rs tested at SHA-256
0acbcafd59b65ec151f87ceb42819cc7dce4f5609e27574302c3b75e9a9ea421.

## Evidence

Change types: non-ui

Proof of change: both 0xa4 and 0xb4 reach 0x220b550 via 0x23cbaa0.
The call at ELF VA 0x220b6bd enters iterator FDE [0x238cb30,0x238cd55).
Initial descent uses +0x220 at 0x238cba0. On exhaustion, 0x238cc30
reads the parent at +0x210 and 0x238cc43 reads its child index at
+0x218. The index below the parent's +0x21a count selects a separator
at 48*i. Before returning it, 0x238cc5b through 0x238cc83 prepare the
next leaf from edge +0x228+8*i. Rust traverses recursively in this
order, checking links, height, lengths and remaining count as adapter
policy. The eleven key slots precede parent metadata and four padding
bytes separate the count from edges.

Runtime logs: offline.log retains FDE hashes, raw instructions (text file
offset VA minus 4096), dispatch table, inner bytes and delayed hashes.
Static offline interpretation only. Synthetic children have five and
5/9/10 profiles, with distinct address bytes around the parent key.
Fifteen profiles produce 9f and sixteen produce dc0010. The two delayed
writers agree and each contains exactly one inner output per fixture.
Only independent Rust runs.

Test results: before.log records the leaf-only baseline summary and
first failure. Direct and delayed outputs improved from 0/16 to 16/16.
104/104 short, tag, pointer, count or height controls rejected. tests.log
records 78 passing tests per profile including damaged links and truncated
child snapshots. Paths redacted. Leaf differential replay unchanged.

## Reproduce

From repository root with existing Cargo.lock and versions in offline.log.
The sibling validator-profile-leaves driver uses type-only-and-schedule
and account-vault-records/probe.rs with rustc --edition=2021 -O. To
reproduce before.log use base Rust and filter writer pairs and AssertionError.

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-profile-interior
    python3 "$p/compare.py" >work/interior.log
    cmp "$p/offline.log" work/interior.log
    s=src/node115-signed-action-four-field
    cargo test --manifest-path "$s/Cargo.toml" --locked --offline
    cargo test --manifest-path "$s/Cargo.toml" --locked --offline --release
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Limits

Height one with one separator tested. No proof of deeper or multi-key
internal nodes, decimal values above 999, malformed native behavior,
allocation errors, compiled identity, masks, relocation, helper or whole
ELF closure. No registration or gate requested. Next check a middle
child ascent into a second separator with a nonzero parent index.
