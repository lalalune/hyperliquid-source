# RE-004 #3908 · Which type does 0x31669d0 decode, and where do spot transfers diverge?

**Scope.** Assets and fixed-point quantities, Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference `979e2fa219541d989738686f494d3d5c00d0d557`. Static analysis of
`artifacts/node/115/hl-node` at original ELF virtual addresses. No captured program ran.
The type check concerns a dependency allocated to action-wire in the registry. It adds
zero first-party assets bytes. The transfer comparisons below are between target bodies.

## Evidence

### MessagePack visitor

The type expected by `0x31669d0..0x316854a` is **UnvalidatedReferenceOracleConfigChange**.
The matching evidence goes beyond the equal instruction layout of the 7,034-byte
[source twin](../RE-010-alt-action-deserializers/README.md) at `0x1983790`.

* At offsets `+117b,+13fb,+15be,+15e8,+16f5` (hex), both bodies pass the expected
  description in RDX with ESI respectively 0, 3, 4, 1 and 2 to their invalid-length
  calls. The first load in the copy, `0x3167b4b` (`48 8d 15 8e cc 2f 03`), reaches
  `0x64647e0`. Its RELATIVE relocation selects `0x7959ea`, and the following word
  is 61. Exactly 61 bytes read `struct UnvalidatedReferenceOracleConfigChange with 5 elements`.
  The original's corresponding pair is `0x641f200` → `0x5cb11e`, also length 61.
* Five duplicate-field diagnostics in the copy load one byte each at
  `0x793bef,0x793504,0x7932e7,0x7931d5,0x793bf1`. In **diagnostic code order**
  those are `c,r,n,m,k`. The fields and expected spelling agree independently
  with the compiled object metadata and the
  [Rust type](../../../src/node115-alt-trading-action-deserialize/src/vote_global.rs).
  The order in the Rust declaration is `m,n,r,k,c`.
* Each body has six direct calls into it from five FDEs. Two in the copy come from
  `0x319d240` at `0x319d4c0` and `0x319dcde`. That caller loads
  `struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements`
  twice via the 73-byte pair at `0x6464b70`. The reference caller `0x1a46510`
  has matching call offsets and description.
* Four table segments of 225, 18, 225 and 5 signed 32-bit entries agree across
  both targets and the corresponding prefixes of the original object table
  records. These lengths split the compiled 473-entry block at the starts reached
  by the next LEAs. Every computed destination is a decoded instruction start in
  its own body. This check covers table contents, including unused entries.

### Implementation and comparison

[records.json](records.json) reproduces the copy packet's 113 referents from
the executable. Each entry is `[field offset, c for code or d for RIP memory,
original VA, copy VA]`. The four-byte field offsets and widths match both the
[copy record](../RE-001-node115-exact-copy-registration/differing.json) for 0x31669d0
and the original [compiled record](../RE-010-alt-action-deserializers/comparison.json)
at source index 284. No new compilation was performed.

| Compared against 0x31669d0 | Raw equal / 7,034 | Equal outside 113 fields / 6,582 |
|---|---:|---:|
| Original compiled bytes, bodies.bin offset 1,613,048 | 6,586 | 6,582 |
| Prior placed operand candidate, body SHA-256 dc93001c… | 6,714 | 6,582 |
| #115 linked twin 0x1983790 | 6,619 | 6,582 |

The 12 fields classified as differing by the prior recursive comparison are all
calls. Many more displacements differ between linked instances. These five pairs
explain the 12 sites, with roles inferred from the original relocation symbols.

| Original → copy | Sites | Original symbol role | Direct comparison |
|---|---:|---|---|
| 0x189f500 → 0x30273d0 | 5 | drop decode error | 56 B, two non-displacement bytes differ |
| 0x1885370 → 0x300cae0 | 3 | drop result of config change or error | 76 B, two non-displacement bytes differ |
| 0x1b8ddb0 → 0x3220210 | 1 | any_inner | 1,860 B equal outside fields, reaches the first drop pair |
| 0x17bbb80 → 0x2f3e510 | 1 | deserialize_option | 355 B equal outside fields, reaches the any_inner pair |
| 0x17b4fb0 → 0x2f3ad70 | 2 | deserialize_enum | 537 vs 580 B, unaligned |

The drop paths differ in how they pass the error payload. In the first pair
the original loads `[rdi+8]` into RDI and the copy adds eight to RDI. For the
second pair the offset is 16. The original tail target `0x189e140` tests low
bits of the incoming value. The copy target `0x3025e80` loads `[rdi]` at
`0x3025e88` (`48 8b 07`) before testing the bits. The type identification
does not establish drop equivalence or the concrete reader and configuration
generic parameters.

### Spot transfer paths

| Path | Submit → apply → credit | Apply debit call → 0x3bfa910 |
|---|---|---|
| Central | 0x2c00460 → 0x2bfd360 → 0x2c01920 | 0x2bfe5fc |
| Recording | 0x54eca90 → 0x54e6510 → 0x54efca0 | 0x54e77ac |
| Timed | 0x54ec710 → 0x54e9610 → 0x54f1270 | 0x54ea8ac |

These names follow [the submit comparison](../RE-010-i3924-spot-submit/README.md).
Each submit calls its apply function at +0x177. The same debit helper receives
ECX=1 at the same apply offset +0x129c. Each credit body also has three direct
calls to this balance helper. The sole direct call into the timed credit body
is at `0x54ea9e3`. Its recording counterpart is at `0x54e78e3`.

The 12,538-byte central apply has a three-byte instruction at +0x12e6,
`45 31 c0` (zero R8D), before the call to [0x2a8a8e0](../RE-004-i3908-b6-user-totals/README.md).
Both 12,535-byte routed bodies call their [accrual helpers](../RE-004-node115-address-ntl-totals/README.md)
at that offset instead. All three pass ECX=1. At `0x2a8a9cd` the flag selects
the saved fifth argument as the amount for the second counter. At `0x54e5b87`
and `0x54e5d07` a zero register is selected for the second increment. Thus
all three request zero for this increment. This explains a local three-byte
difference. The central stack and other calls also differ.

| Recording vs timed | Length each | Raw equal | PC fields | Differing destinations | Layout fields | Remaining equal |
|---|---:|---:|---:|---:|---:|---:|
| Apply | 12,535 | 12,336 | 103 | 12 | 29 | 12,007 / 12,007 |
| Credit | 5,581 | 5,273 | 126 | 10 | 18 | 5,005 / 5,005 |
| Nine aligned first-level helper pairs together | 10,349 | 9,788 | 218 | 5 | 58 | 9,245 / 9,245 |

For the two main pairs **45 of 47** changed state operands are larger by
`0xb70` in the recording copy. The exceptions pass the event destination
`+0x7c0` in place of `+0xb9b` via LEA at apply +0x16bc and credit +0x1105.
Both paired calls at apply +0x17f1 and credit +0x124d use the recording slot
`0x64ebc18` → `0x51fb310` or timed slot `0x64e6ad0` → `0x3fbb2a0`.
The [recording writer](../RE-004-i3908-p02b-event-writers/README.md) can forward
the event. This is a concrete reason to keep sink behavior separate.

The transfer table tests structural similarity only. PC fields are external
E8/E9 rel32 and RIP disp32. Layout fields are checked four-byte displacements
or add immediates, **not relocations**. Each recorded layout row gives the
instruction offset, field offset, recording value, timed value and the two
raw encodings. Every other byte, including local branch encodings, is compared.
The helper set is the union of the main pairs' changed call destinations,
excluding the credit pair already checked. Two unequal-size helper pairs,
`0x54e03e0/0x54df920` (2,776/2,739 B) and `0x51fb310/0x3fbb2a0` (394/384 B),
receive no aligned comparison. Register calls remain unresolved, including
12 in each apply body. See `register_calls` in the records.

## Reproduce

Run from the reference repository root with Python 3.12.14, Capstone 5.0.7
and the digest-specific FDE index. The offline run used Darwin arm64 and GNU
readelf 2.47.20260726. Recreate a missing index with `make fde-index`.
[offline.log](offline.log) gives the section coordinates, hashes and validation
output. [verify.py](verify.py) re-reads every selected start and extent from
the original .eh_frame FDE. Incoming xrefs scan .text for E8/E9 rel32 and
check instruction boundaries from the enclosing FDE. No RELATIVE relocation
points to the eight scanned entries. Indirect callers can still exist.

```sh
p=research/work-items/RE-004-i3908-pair23-B-xrefs
python3 -B "$p/verify.py" > work/i3908-xrefs.json
cmp work/i3908-xrefs.json "$p/records.json"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Results and limitations

[offline.log](offline.log) is the run at the reference commit. Its digests of
verify.py and records.json predate selecting the copy record by address
instead of by index. That edit removes only the placed-file offset and the
registry file digest from the output.

Two runs produced the same JSON. Eight single-bit changes in memory were
rejected independently of the image digest check. They affect the type name,
its length, a field key, the parent name, a jump-table entry, a state operand,
the event slot and the accrual selector. The verifier refuses Python -O.

No Rust or catalogue changes and no gate requested. Full transfer identity
still needs independent source builds and helper, table, unwind and event
closure. The comparison does not run transactions or compare runtime effects.
A next step is to recover the unequal 2,776/2,739-byte check helpers, which
are reached twice in each routed transfer.
