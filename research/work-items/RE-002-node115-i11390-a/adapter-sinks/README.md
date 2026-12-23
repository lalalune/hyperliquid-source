# RE-002 #11390 • Remaining libstd adapter sinks

Foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 02aae6164611425769d51242052cf94e4fecf9a4. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two matching static runs on Python 3.12.3, pyelftools 0.33,
GNU ar 2.42 and published x86_64-unknown-linux-gnu rustc 1.95.0
(59807616e, MIT OR Apache-2.0). Reuses stdio-adapter-tables and its
pinned prerequisites. No rebuild or captured execution.

    p=research/work-items/RE-002-node115-i11390-a/adapter-sinks
    python3 -B "$p/compare.py" | cmp - "$p/offline.log"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log preserves raw object then target bytes per BODY,
FIELD offsets, ELF types and destinations, FDE and LSDA bytes, and decimal
dynamic relocation triples. The base make verify failed on the packet
digest for src/exchange/src/perp_trade_limits.rs and make catalogue-check
failed at tools/byte_progress.py:390 on unpinned comparison evidence.

Proof of change: The previous packet left three of five RELATIVE references
to 0x5c742f0 unresolved. The other three identify these libstd sections.

| Table | Section | Inferred sink | write_str | write_char | write_fmt |
|---|---|---|---|---|---|
| 0x64c2de8 | 2826 | Cursor | 0x5ca5a90 | 0x5cacd00 | 0x5cace30 |
| 0x64c2e30 | 2831 | Vec | 0x5ca5b30 | 0x5cace50 | 0x5cacf40 |
| 0x64c2ec0 | 2837 | Unix Stderr | 0x5ca5c70 | 0x5cad190 | 0x5cad230 |

## Implementation and comparison

Follow the four absolute object relocations through each target table.
Check whole FDE-bounded methods, including the write_fmt back edge at
+9 and dispatch to core::fmt::write. Cursor uses memcpy and a short-write
error. Vec uses memcpy and the linked RawVec reserve helper. Unix write_char
calls write_str, whose mov edi,2 at +53 rejects section 2839's equally
sized stdout candidate. Wrong table displacements, adjacent destinations
and sampled byte flips fail comparison.

Section 3280 matches 21 error records. Only one sits between copies of
3277 and 3283. Section 3912 is the only matching panic site without that
short-write record immediately before it. These layout inferences predict
all corresponding displacements. No masks. PC-relative values use S-4-P.

## Results and limitations

Nine methods improve from 1125/1219 raw object bytes to 1219/1219 placed
across 29 fields. Controller should check BODY ranges for existing placed
coverage before registration, plus 336 FDE and 60 LSDA bytes. No additive
coverage assumed. Table destinations are observed inputs checked against
compiled code, not independent predictions of linker order. Runtime import
implementations, CIE identity, other kinds of references and all full
gates remain open. Next distinguish the equal-size Vec and Unix write_fmt
callers by their table loads and prove their panic paths.
