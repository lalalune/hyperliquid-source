# RE-010 #3919 · Begin-block comparisons after relocation updates

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. This packet rechecks original
Rust builds. It adds no windows or placement credit.

## Blocker

At e9b6aefd38, the archive checks in
`tests/test_exchange_three_bodies_115.py` selected only active evidence
paths. Relocation wave 2 retained the original unlinked comparisons under
`prior_candidate`. Four begin-block tests therefore lost 11 entries from
their lookup. For example, the L1Map test expected `0x2cfc3e0` and found
an empty list. The shared lookup also missed the pretty field serializer
archive. The original probes still supplied all the bytes needed for this
check. The test now follows a prior record only when it has the requested
evidence path and matches the active ID, component, dependency, target,
range and target digest. It checks the unlinked file, offset and body hash
against the original packet and hashes the authenticated FDE bytes.

## Evidence

Run `python3 -uB research/work-items/RE-010-i3919-exchange-begin-block-unlinked/verify.py`.
The [offline log](offline.log) shows the original verifiers running each
probe in two fresh Cargo target directories under work/, including the
original symbol, operand, instruction and caller controls. All builds use
Rust 1.95.0 with `--release --offline --locked`. The table counts only
the affected prior records. Additional controls in the original probes
do not contribute to these totals.

| Original probe | FDEs | Bytes |
| --- | ---: | ---: |
| [Drop wave 2](../RE-010-i3919-exchange-begin-block-drops-wave2/) | 4 | 258 |
| [Drop wave 3](../RE-010-i3919-exchange-begin-block-drops-wave3/) | 4 | 840 |
| [Drop wave 4](../RE-010-i3919-exchange-begin-block-drops-wave4/) | 2 | 321 |
| [L1Map collect](../RE-010-i3919-exchange-begin-block-l1map-collect/) | 1 | 354 |

The 1,773 bytes describe existing extents. The comparisons use each probe's
original RELA masks and exclude placed operands from reconstruction credit.
The enclosing begin-block FDE at `0x2bdf8f0` remains uncompared. There is
no claim about the original private types or whole-component identity.
