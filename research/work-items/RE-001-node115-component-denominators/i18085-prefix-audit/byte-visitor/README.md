# RE-001 #18085 — Can a complete success path hide all mismatch handling?

Action-wire and foundation, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1f23a75a95d4522da00ca17456887176b223a5e5. Static observations only.

## Reproduce

From repository root, Python 3.12.3 with assertions and Capstone 5.0.7.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit/byte-visitor
PYTHONPATH=tools python3 "$p/check.py" | diff -u "$p/raw.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_catalogue_inventory_packets
```

## Evidence

The adjacent calls at 0x2024a63 and 0x3a7d5c3 return to the same R15
assignment as the first string call in each caller (see ../caller-branches).
The byte visitors cover FDEs [0x2888920,0x28889bc) and [0x445c310,0x445c3ac).
raw.log includes complete VA disassembly. Length four followed by four
separate byte tests for time produces zero and returns at +51. Every
mismatch jumps to +52. Flipping displacement byte +18 redirects the
length mismatch to the ret at +51 and fails comparison.

## Implementation and comparison

Replayed RE-010-alt-action-deserializers comparison.json sources[1793],
compiled Rust visit_bytes at bodies.bin offset 1290957. This is a separate
candidate from the registered fp-dbg-w2 comparison. No new build. Both
bodies match 133/156 raw, 52/52 prefix and 132/132 outside six four-byte
relocations. The suffix alone matches 80/80 outside masks.

| Operand offsets | Static resolution in both suffixes |
|---|---|
| 57 | RELATIVE slot 0x64df640 to 0x141ca00, labelled String::from_utf8_lossy |
| 74, 87 | Same time descriptor and unknown-field helper as each sibling in ../links.log, respectively 0x643ff18 and 0x2cf1270 or 0x648b1a8 and 0x45a8ef0 |
| 110, 144 | RELATIVE slot 0x64df4a0 to 0x635de30, labelled _rjem_sdallocx, on normal and apparent unwind paths |
| 152 | PLT 0x63f0a50 via JUMP_SLOT 0x64ee178, dynamic symbol _Unwind_Resume |

Both signed JLEs bypass cleanup on nonpositive stack words. Flipping
byte +57 still passes masked comparison but misses the relocation slot.
Labels are candidate attribution. Static linkage does not establish the
runtime binding or the full semantics of each callee.

## Results and limitations

In-memory module_code probes per FDE count 156 for a full window, 52
for the prefix and 156 for the suffix including 52 unmatched. Thus even
a prefix ending in ret would drop 104 bytes per body. The real windows
are complete. No new registration, gate or tool change proposed.
12 inventory tests passed. On the preceding base 65907f52366ee9ab2aa1480ae310f528ecaaa311
make verify reported a perp_trade_limits.rs packet mismatch and make
catalogue-check reported stale research/catalogue/components.json.
Next check the caller dispatch selecting byte versus string inputs before
inferring which input forms can reach each mismatch edge.
