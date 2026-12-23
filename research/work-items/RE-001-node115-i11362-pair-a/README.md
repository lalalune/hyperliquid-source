# RE-001 #11362 · Who owns the reference oracle configuration?

**Proposed owner is risk** for the two split types `ReferenceOracleConfigs`
and `ReferenceOracleConfig` in the paths below. This includes a previously
unknown resolver and a disputed writer. The component assignment is an
inference from #115 dataflow. Rust declaration paths remain unobserved.

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial checkout `f4e5fbc811a78e03a8e687943a2c8276e93a1d5f`. The shared
checkout advanced during analysis. [Validation](validation.log) identifies
the revision used for replay. Static only, no external source or node execution.

## Evidence

The [type table](../RE-001-node115-function-owners/type-owners.tsv) splits
both types between risk and assets. [raw.tsv](raw.tsv) pairs historical
`seed` rows with current `registry` rows by start, then records instructions,
ELF RELA entries, descriptors and keys. ELF VAs are unrebased, ends exclusive.
Subtract 0x1000 for .text file offsets and 0x2000 for .data.rel.ro and .got.
The other exported sections use VA as file offset.

### Observations

1. **Read.** The RELATIVE-backed descriptors at 0x641f360, 0x641f460 and
   0x641f450 name ReferenceOracle (4), ReferenceOracleConfigs (2) and
   ReferenceOracleConfig (5). In 0x1b258c0, length 3 and bytes 72 6f 63
   select `roc` via 0x1b25f72 → 0x1b2622c → 0x1b2633c. After the duplicate
   guard, 0x1b2635f calls 0x1c0c170. Its one-byte `d` branch at 0x1c0c770
   calls 0x1a88450 at 0x1c0c78e. Its `kto` branch at 0x1c0c994 instead
   calls 0x1c0da60 at 0x1c0c40d. For a successful `d` as final field,
   tag 9 takes 0x1c0c2e0. The 16 bytes from stack +0x40 and trailing
   fields from +0x50/+0x52 go through +0x1e0, +0xee and +7. At 0x1c0d0c5
   they join the 32-byte prefix in a 56-byte result. Stores at 0x1c0d157
   and 0x1c0d351 put the default at result +0x20..+0x38.
2. **Second copy.** 0x4c0e870 → 0x4b7e420 → 0x4b8e8f0 repeats the
   descriptor chain. The last reader builds a cursor at RSP and calls
   0x4841a00 at 0x4b8f899. That visitor shares its caller's exact
   five-element descriptor 0x6499e48. Its success block 0x4841b84 writes
   +8, +16, +24, +25, +26 and tag 9 at +0. This identifies the specialization
   even without a registered window. Reachability of success for arbitrary
   copied bytes is untested.
3. **Write.** In 0x366fbf0 the `roc` literal at 0x79d2ac precedes
   `lea rsi,[r15+0x40]` and the call at 0x366fea2 to 0x4208480.
   The following optional `pxdg` uses +0x78, leaving exactly 56 bytes.
   The writer sends the original base to 0x3c6e7c0 for `kto` at 0x4208754.
   Its inlined `d` has the following layout, also consumed by the resolver.
   Offsets are hex. The override column uses the value pointer in RAX.

| Key | Writer load VA | Default offset | Override value or absence | Result offset |
|---|---|---|---|---|
| n | 4208610 | 20 | +08 if byte +00 nonzero | 00 |
| r | 4208658 | 28 | +18 if byte +10 nonzero | 08 |
| m | 420859c | 30 | +22 unless 3 | 10 |
| k | 420851d | 31 | +20 unless 2 | 11 |
| c | 4208526 | 32 | +21 unless 2 | 12 |

4. **Use.** At 0x366fbbe the Location at 0x6468b20 resolves to
   `l1/src/clearinghouse/oracle/reference_oracle.rs:211:25`, in the
   risk scope. The same FDE passes owner +0x40 in RSI, output at stack
   +0x38 in RDI and a key in RDX. 0x366f966 calls through 0x64e8cc0,
   RELATIVE at file 0x150c18 → **0x4209a50..0x4209b72**. The other
   three FF 15 references at 0x366e7fc, 0x366ef1e and 0x366f63e each
   also derive RSI from +0x40. The resolver's tree path computes
   node +0xb8 + 40×index after 0x35bde50. The other path after 0x455bfa0
   uses a wrapped 56-byte stride plus 16. A miss at 0x4209b54 copies
   all 24 default bytes. Hits at 0x4209afd..0x4209b52 select and store
   the five fields above. The source-anchored consumer tests output +16,
   reads +17 in the zero-mode arm and loads +8 into XMM0 at 0x366f993
   for the floating threshold. This connects policy use to the same
   layout independently of serializer labels.

### Inference and review scope

The previously [registered writer](../RE-007-node115-dex-registry-rmp-key-tracker/)
adopted PerpDexKeyTracker from a JSON label. The [parent writer](../RE-001-p15-reference-oracle-writers/)
identified `roc`, and [earlier duration work](../RE-007-risk-oracle-special-duration/)
identified the lookup slot. The five-way default/override mapping above joins
those observations to named decoders. It supports a risk-owned configuration
resolver and a correction of the writer label. The association-list probe's
unsigned-pair semantics cannot be deduced from its outer writer match.

| Selected starts | Existing allocation | Proposed risk role |
|---|---|---|
| 0x1c0c170, 0x4b7e420 | assets | ReferenceOracleConfigs readers |
| 0x1a88450, 0x4b8e8f0 | assets | ReferenceOracleConfig readers |
| 0x4208480 | dex-registry | ReferenceOracleConfigs writer |
| 0x4841a00 | unregistered, split lead | ReferenceOracleConfig sequence visitor |
| 0x4209a50 | unregistered, unknown | effective configuration lookup |

## Reproduce

From the repository root with Python 3.14.10 and Capstone 5.0.7, x86-64
Intel syntax, no skips or masks. The verifier reads one registry shard at
a time and checks exact starts, extents and target hashes for present rows.

```sh
p=research/work-items/RE-001-node115-i11362-pair-a
sha256sum artifacts/node/115/hl-node
python3 -B "$p/verify.py" --emit | cmp - "$p/raw.tsv"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

Static attribution only. No Rust build, byte comparison, or new matching
credit. No edits to shared tables. The repository checks are coordinated
separately. No acceptance gate requested.

## Results and limitations

14/14 selected FDEs decoded through exclusive ends with .eh_frame_hdr
lookup and actual PC-relative .eh_frame starts and lengths. Seven proposed
assignments, seven context FDEs. 12 direct calls and four slot calls checked.
The .text scan covers FF 15 to this slot only. Other indirect paths, helper
semantics, exhaustive CFG coverage, full type families and source equivalence
remain open. Nine in-memory mutations re-decode changed instructions after
digest validation and require specific rejection independently of
the raw record comparison. No captured file is changed.

Next check the actual `kto` iterator at 0x3c6e7c0 against the 16+40 byte
layout and trace the JSON writer independently before extending the correction.
