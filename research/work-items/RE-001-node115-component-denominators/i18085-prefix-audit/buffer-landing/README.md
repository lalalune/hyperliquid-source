# RE-001 #18085 — Does the last return cover the byte-buffer path?

Action-wire and serde_core static observations, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d92a3662d0a897377e68c5131b215cbafa75dc09. Only this packet changes.

## Reproduce

Repository root, Python 3.12.3 with assertions enabled and Capstone 5.0.7.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit
PYTHONPATH=tools python3 "$p/tag-dispatch/check.py" | diff -u "$p/tag-dispatch/raw.log" -
PYTHONPATH=tools python3 "$p/buffer-landing/check.py" | diff -u "$p/buffer-landing/raw.log" -
(cd "$p/buffer-landing" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=tools python3 "$p/census.py"
python3 -m unittest tests.test_catalogue_inventory_packets
```

## Evidence

Second-table tag 14 in ../tag-dispatch calls a wrapper with a pointer
to three words. It forwards words one and two (zero-based) to the byte
visitor. On normal return it skips deallocation for zero word zero and
otherwise preserves RAX across deallocation. Exceptional cleanup also
tests word zero before resuming. VAs below come from the call instructions
and the FDE-linked language-specific data areas in .gcc_except_table.

| Caller site | Wrapper call to visitor | Wrapper pad | Visitor call to unknown-field helper | Visitor pad |
|---|---|---|---|---|
| 0x2024a81 | 0x28453f3 | 0x2845417 | 0x2888976 | 0x288899d |
| 0x3a7d5e1 | 0x43e9963 | 0x43e9987 | 0x445c366 | 0x445c38d |

The action-zero records cover [16,24) in each wrapper and [71,91)
in each visitor relative to its FDE start. Landing offsets 55 and 125
begin immediately after ret, leaving 30 and 31 bytes respectively.
Decrementing only the landing byte in each table selects ret while
preserving every code byte. This resolves the previously inferred
cleanup edges statically. No assertion that either call actually throws.

## Implementation and comparison

Complete RE-002-node115-deps-wave-content u2 compiled Rust visit_byte_buf
candidate at bodies.bin offset 596176, including a different symbol hash
from the registered 0x28453e0 candidate. Raw 70/85 and 71/85 in table
order, both 69/69 outside four 4-byte masks. Offset 20 resolves to
0x2888920 or 0x445c310. Offsets 42 and 73 use RELATIVE slot 0x64df4a0
to 0x635de30. Offset 81 reaches PLT 0x63f0a50. The replay of
../byte-visitor verifies the same deallocator and _Unwind_Resume linkage
and both complete 156-byte visitor comparisons. No rebuild or source
LSDA equivalence claim.

## Results and limitations

In-memory module_code probes count 125 bytes for the visitor prefix
through both returns, 156 for the complete window and 156 for the
31-byte suffix including 125 unmatched. The live registry census found
24137 exact and 1771 absent among 25908 eligible intervals. No live
partial prefix, new registration or gate requested. Twelve inventory
tests passed. Next check the caller's own exception table for the
difference between direct and wrapped byte visitor cleanup.
