# RE-005 #3907 · Allocation in the four-word reader's static error payload

Serialization, Linux x86-64 #115 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a37b6668ebe2a2a0aa8883a0d26d0005ddebd19d. Static ELF VAs only.

## Evidence

Replayed wire-std-link and wire-payload-tables with identical logs.
The latter follows the reader errors through the odd message tag to
the table whose RELATIVE entry at 0x64c31a8 selects 0x5ca6200.
The installed std method has 76 bytes including a shim call and
alignment argument. The target FDE ends at 0x5ca6241. It saves two
words, passes 16 in edi at +14, calls via 0x64df480 and branches on
null at +28. Success stores both words and returns the data pointer
and 0x64c3e20. Failure passes 8 then 16 to the call via 0x64df490.

Independent take.rs models the one-argument allocator ABI and unsizes
a pointer to the stored slice into an Any trait object. This is a
standalone comparison probe with no Cargo dependencies. take.ld binds
both external symbols to observed destinations as layout inputs only.
Those bodies are absent. Never execute this PIE.

## Reproduce

From repository root with work/ present. Python, Capstone, rustc and
LLD versions in offline.log. Exact flags in replay.py. No std archive
is linked here despite the shared setup reporting its hash.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-payload-alloc
    python3 -B "$d/replay.py" >work/i39alloc.check
    cmp work/i39alloc.check "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Two builds agree. One complete 65-byte method has 64 raw equal bytes,
zero raw-equal bodies and one relocation-only difference. Only the
failure call disp32 at +61 is interpreted by destination. The compact
GOT lacks the intervening target slot for 0x160bee0. Both calls resolve
to the expected addends. Controls change arguments, null branch,
displacement and destination. The 32-byte table, its method relocation
and 16-byte type constant match. Forced frames give a separate type_id
extent mismatch (19 vs 14), excluded from that count. No registration
or gate requested. Allocator internals, unwind, original compiler flags
and whole-link placement remain open. Next trace the null arm through
0x141e251 and its indirect destination.
