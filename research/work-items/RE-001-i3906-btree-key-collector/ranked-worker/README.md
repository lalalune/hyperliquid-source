# RE-001 #3906 — How does the ranked bridge enter a worker?

Foundation utilities, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference d6c5723be79632546d84c82976cba4dffaab0dd2.
Only this packet changes. RE-007-node115-risk-rank-collect already
registers the bridge and consumer including indirect growth. Neither
needs another registration. The unresolved split edge was the call
at ELF VA 0x3ebd964 (e8 27 47 cd ff).

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, GNU readelf 2.42 and Cargo/rustc 1.95.0 (59807616e) run

    d=research/work-items/RE-001-i3906-btree-key-collector/ranked-worker
    python3 "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Use --emit to regenerate records, proposal and source hex. MIT replay
uses ranked-bridge/profile.toml and deps.lock, preserving vendored
Rayon 1.10.0 and rayon-core 1.12.1 licenses. It applies the ranked-consume
key copy and bool capture to the independent bridge probe. Switching
the crate type from cdylib to bin with a retained project reference
changes the 194-byte TLSGD dispatcher to 189 bytes with GOTTPOFF.
The release link allows unresolved allocator and application imports
only to retain prelink objects. Never run that output. Tests run
separately with local fixtures and the test allocator.

## Evidence

Two clean offline ThinLTO builds agree. The bridge relocation at +341
names the dispatcher. Its load of FS minus 0x488 agrees independently
with the accessor at 0x5bbd780. A worker goes straight to 0x3b88f90.
On null the code calls global_registry through 0x64e4e70 and reloads
TLS. Still null selects LocalKey::with via the key at 0x6474550.
Otherwise it compares the registry at worker +0x110 and branches to
0x3b90b30 on inequality. The latter injects callback 0x3719c50 and
waits via 0x64e6cb0. The cold path injects 0x371e650 and waits through
0x64e6cc0. Both call 0x5bbfe20. Names follow Rust object relocations
and rayon-core registry.rs. This establishes static paths only.

## Implementation and comparison

records.json keeps complete FDEs, source and target bytes, all 34
four-byte fields, destinations, RELATIVE bindings and panic locations.
PC-relative placement uses S-4-P. The one GOTTPOFF IE to LE relaxation
at +15 also rewrites the preceding three bytes preserving R15.
Raw agreement is 163/189, 467/518 and 427/486 in dispatcher, cross
and cold order. All 1193 bytes agree after placement. Shifted raw
windows and one bit flip per placed byte fail equality. Both Rust
ordering and split tests passed. They do not exercise every TLS state.

## Results and limitations

Three complete relocation-qualified dependency windows, zero raw
matches. Controller candidates in proposal.json. No foundation gate
requested. External bodies, full TLS layout, LSDA, linked imports
and ELF identity remain open. Next compare join and the injected job.
