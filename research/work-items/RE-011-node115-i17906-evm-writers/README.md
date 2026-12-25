# RE-011 #17906 · Keep EVM readers and writers in the #115 ABCI call table

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Change types: non-ui. Static ELF comparison only. Base `c4db87ea0eec8e557ab3191dcd55b63777366089`.

## Blocker and result

The ABCI call-target closure test reported a regression at `0x275dbc0`.
The EvmState and HyperEvm reader registrations in `4b57034b5417` and
`adbe8ae3945e` removed three complete writer comparisons from the EVM shard.
The two pairs of registrars each reused one prefix. The registrar at that revision
removed all IDs starting with the packet prefix before writing replacements.
The two writer packets now use distinct prefixes. The reader IDs, writer
bodies, extent evidence, owner labels and relocation lists stay unchanged.

| Site | Destination | Raw equal | Relocations | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x29a6868 | 0x275dbc0 | 525/564 | 10 | 524/524 |
| 0x56740bd | 0x518d280 | 571/610 | 12 | 562/562 |
| 0x3d3303c | 0x434af20 | 1159/1298 | 38 | 1146/1146 |

All three are relocation-qualified only. Two fresh builds per writer packet
reproduced the original compiler bytes. [Build controls](build.log) include
missing and duplicate relocations. [ELF comparison](comparison.log) records
the callers, nine body hashes and opcode controls. The six readers use
their archived compiler bodies. The live ABCI suite passed 4/4 including
the GNU objdump check. These are restored historical comparisons. Full
EVM identity, relocated destinations and hosted CI remain open.

## Current replay at `2bcb8cb9001e4f5cfea52860f5d14341c9bb8465`

The reader registrar now keeps rows with another packet's evidence, even
when they share a prefix. The historical six-row expectation failed because
both readers together retained all three legacy writers. The current
[scratch run](current-replay.log) checks all nine rows, then attempts to
register the renamed writer at `0x275dbc0`. The duplicate must fail and
leave the scratch index and shard byte-identical. Starting again with
empty scratch windows, the real reader and writer registrars retain nine
relocation-qualified comparisons through both orders and repeated writes.

The #115 relative fields at `0x29a6868`, `0x56740bd` and `0x3d3303c` still
resolve to the three destinations above. All now belong to set C of the
ABCI caller inventory. Their combined 2,472 bytes still have 2,255 raw
equal bytes and 2,232 equal bytes outside relocation fields.

## Original offline replay

Run from the repository root with the project Python dependencies and Rust
toolchain. The original run gave the old IDs to the
three writer rows, then ran the reader registrars. Only
six readers survived. With the distinct writer prefixes all nine survive
both orders and a repeated writer registration. The [transcript](replay.log)
includes the totals from byte_progress.load_coverage against the pinned ELF.
The fixture uses a temporary directory under work and never executes the node.

```sh
set -eu
p=research/work-items/RE-011-node115-i17906-evm-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
python3 -B research/work-items/RE-011-evm-state-rmp-275dbc0/census.py
python3 -B research/work-items/RE-011-evm-hyper-rmp-434af20/census.py
python3 -B "$p/replay.py"
python3 -B tests/test_abci_call_target_closure_115.py -v
```
