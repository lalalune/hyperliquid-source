# RE-005 #3907 · Optional Qc after BlockParent

Serialization fork, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a23b981ce77b9e272e3154b23ef694b92a5615a0. Change types: non-ui.
Independent Rust in src/node115-bincode-container-codec/src/lib.rs and
tests/optional_qc.rs. Runtime logs: offline.txt (checkout path removed).

## Reproduce

At repository root on the implementation revision with logged versions run

    d=research/work-items/RE-005-node115-part-serialization-29-proof/optional-qc
    bash "$d/run.sh"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Only local Rust and static ELF inspection. Two optimized comparison logs
must agree. Replay helpers reuse the sibling parent-timeout-map packet.

## Evidence and implementation

Proof of change: previously only parent-bound certificates could be read.
The caller at ELF VA 0x2cdc513 calls the complete FDE [0x232b370,0x232b4d2).
A configured limit checks overflow before adding one, stores before comparing
the old count to the limit and checks EOF afterward. One raw byte selects
absence (0), nested certificate (1) or error 5 with the widened byte at +12.
The type name and allowed range resolve through two RIP-relative references.
The nested call at 0x232b3e6 reuses 0x2e3c2e0 (see parent-prefix, parent-rows,
parent-row-order and parent-storage). Its error niche 2^63+1 becomes 2^63+2
after copying the 32-byte error. Absence uses 2^63+1. Rust shares the five
words, fixed bytes and map conversion. Field names remain inferred.

## Results and limitations

Test results: 34/34 per locked profile including 256 tags, overflow,
limit before EOF and 40 nested cuts. Full object function comparison
30 same-offset bytes across 330 compiled and 354 target, no masks.
All seven conditional mnemonics agree in order. Both referenced objects
match (48 bytes at 0x5eb1f5 and 16 at 0x451270). All three displacement
mutations rejected. The object calls decode_qc via GOT versus direct in
the target. This maps the role only. Stack use, error stores, branches,
linked relocations, helper identity, unwind and whole ELF remain open.
No registration or gate requested. Next integrate the caller through return.
