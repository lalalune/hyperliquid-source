# RE-001 #11355 · #115 withdrawal event twins

Can a Rust implementation recover both uncovered 32-byte callback bodies and
attribute each from its own users? Linux x86-64 node #115 only, ELF VAs before
load bias, artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Independent MIT source and evidence in this directory. Review baseline
45bdeafe4ff102700e1fd6186ba8396f6b380345. The local exact-copy-registration
strict.json identifies #11355 and now lists seven rejects. The supplied count
of 90 is stale. This is a valid unmatched-pair subtask outside those seven.
No hosting metadata was queried.

## Observations

The seed catalogue has no address rows. Starting with work/index/node-115-fde.tsv
and excluding aligned registry overlaps exposed the pair. Replay recomputes
.text extents from .eh_frame via the existing exact-copy Image reader, checks
all 32-byte frames for raw identity with the independent object symbol, and
checks both intervals against the loaded registry. Exactly two match. Neither
had a registered window at review. RE-001-i11391-w13n46-leaf-frame reported
a same-length **unequal** tag-first holdout at 0x2bdd230. RE-007-i3920-register-asset-transfer
identified its event role. This result closes the instruction-order mismatch
and establishes a second match and two more callback paths at 0x54a4470.

Both 0x2bdd230..0x2bdd250 and 0x54a4470..0x54a4490 return RDI in RAX,
load [RSI] and [RSI+16], store the high and low halves to [RDI+24] and
[RDI+8], then write 0x8000000000000013 at [RDI] and return. No calls,
external data references, dynamic fixups in the bodies or object code
relocations. body.bin is extracted from rustc output before comparison.

| Callback LEA | Stack argument | Withdrawal FDE | Indirect call | Subsequent sink slot → addend |
|---|---|---|---|---|
| 0x2c47120 | 0x2bdd230 | 0x2a80930 | 0x2a80af1 | 0x64e6ad0 → 0x3fbb2a0 |
| 0x55ab02f | 0x54a4470 | 0x5479df0 | 0x5479fb1 | 0x64e6ad0 → 0x3fbb2a0 |
| 0x55ac0ff | 0x54a4470 | 0x5479b60 | 0x5479d21 | 0x64ebc18 → 0x51fb310 |

## Inference and limits

Each caller stores the LEA result at [rsp]. The return address, six pushes
and 0x118-byte allocation put that slot at [rsp+0x150]. The withdrawal code
loads it into RAX and calls through RAX with output at rsp+0x60 and input
at rsp+0x40. All three recipients are assets windows in
RE-004-i3908-b7-withdraw-and-burn. This supports assets ownership separately
for each callback. Distinct downstream sinks belong to the surrounding functions.
The model covers only a 40-byte prefix with aligned initialized input words.
Concrete Rust types, tag name, original ABI, complete event layout, all callers,
sink equivalence and linked-node behavior remain open.

## Evidence

Change types: non-ui

Test results: Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42,
rustc 1.95.0 (59807616e). From repository root run the following.

```sh
set -eu
p=research/work-items/RE-001-node115-i11355-b
python3 -B "$p/replay.py" > work/i11355-b.log
cmp work/i11355-b.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Replay runs rustc +1.95.0 --edition=2024 -O on event.rs with --test and
separately --crate-type=lib --emit=obj in a temporary work directory.
Only the independent test runs. Initial generation used the same Python
command with --emit to save body.bin and candidates.json. make doctor passed.
make verify reported the pre-existing tools/elf_index.py packet digest mismatch
on bf0aa906413e5f939677e90712503e713629347f. A later repeat timed out.
The broad python3 research/work-items/RE-001-node115-exact-copy-registration/search.py
--remaining run hit a Boat gateway timeout. No global exhaustion claim.

Proof of change: two candidate rows, 64/64 raw bytes, zero masks. Coordinator
can register both together and rerun the broad copy search. No registry,
catalogue or acceptance gates changed.

Runtime logs: offline.log records the compiled and target bytes, comparisons,
guard test, single-bit mutation at every offset of each target and xrefs.
