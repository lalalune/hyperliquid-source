# RE-001 #3925 · vaults: Rust literal sections at PC32 references of vaults harness builds

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.
Partial: this closes some literal data referenced by registered code. It does not close the
vaults data, the .data.rel.ro records (Locations, vtables) or the relocation gates.

## Question

Which complete read-only literal sections referenced by registered vaults code can be
reproduced from the vaults harness builds that already reproduce that code?

## Method

[replay.py](replay.py) loads `compare()` of
[RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md) unchanged
and gives it six vaults harnesses ([build.sh](build.sh)) instead of the foundation dispatch builds.
The rules are those of that packet. The compiled function must equal its registered window
except zero-filled relocation fields. The literal must be a whole unmerged `.rodata.*` input
section (ALLOC only, no relocations, at least 8 bytes) reached by a PC32 field whose decoded RIP
operand ends the instruction. The section start is field VA + displacement - symbol offset - addend.
The whole payload must equal node #115 without masks, must differ one byte to either side, and
three bit flips per section must be detected. Sections already registered by other data-window
evidence are skipped. Each section is allocated to the component (and dependency tag) of the
first matching consumer window. That names one consumer, not exclusive ownership.

## Result (see [offline.log](offline.log))

- 72 new sections, 1,433 bytes, all raw-equal, from 34 consumer windows, all reached by LEA.
- By consumer owner: vaults 24, foundation 13, action-wire 12, node-runtime 6, staking 4,
  bridge 3, dex-registry 3, exchange 3, storage 3, orderbook 1. Dependency-tagged rows keep
  the tag of their consumer window (shards `dep-*-vaults-literal.json`).
- [census.py](census.py) lists RIP-relative references from the functions that
  [the vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md) assigns to vaults.
  Before this packet: 294 references into `.rodata` without a data window. After: 265.
  Unchanged: 164 references into `.data.rel.ro` and 6 into `.data`, none covered.

## Negative results

- Three harnesses do not build with `--offline --locked` (`memchr v2.8.3` is not patched to a
  vendored path): RE-001-i3925-vaults-mode-enum-json,
  RE-001-i3925-vaults-action-and-subaccount-serialize and RE-001-i3925-vaults-perp-dex-state-json.
  They are left out.
- Most remaining vaults `.rodata` references come from windows whose evidence has no buildable
  harness (relocation-placement packets) or from uncompared functions.

## Reproduce

From the repository root, Linux x86-64, rustc/cargo 1.95.0, Python 3.12 with Capstone and pyelftools:

```bash
bash research/work-items/RE-001-i3925-vaults-rodata-literals/build.sh "$TMPDIR/vlit"
python3 research/work-items/RE-001-i3925-vaults-rodata-literals/replay.py "$TMPDIR/vlit"
python3 research/work-items/RE-001-i3925-vaults-rodata-literals/census.py
python3 -m unittest tests.test_vaults_rodata_literals_115
```

Registration used `replay.py <out> --discover --register`, which writes
[compiled.bin](compiled.bin), [records.json](records.json), the `*-vaults-literal.json` shards and
the evidence digests in `research/data-windows.json`.
