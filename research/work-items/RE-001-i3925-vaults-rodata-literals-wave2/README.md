# RE-001 #3925 · vaults: Rust literal sections, wave 2 (33 more harness builds)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.
Partial: this registers more complete literal sections reached from registered code. It does not
close the vaults data, the .data.rel.ro records or the relocation gates.

## Method

Same rules as [wave 1](../RE-001-i3925-vaults-rodata-literals/README.md): [replay.py](replay.py) runs
`compare()` of [RE-001-node115-rust-literal-rodata](../RE-001-node115-rust-literal-rodata/README.md)
unchanged over the 33 harnesses of [builds.txt](builds.txt) (built by [build.sh](build.sh)). A compiled
function must equal its registered window except zero-filled relocation fields; the literal must be a
whole unmerged relocation-free `.rodata.*` input section reached by a PC32 field; the payload must equal
node #115 without masks, differ at a one-byte shift either way, and reject three bit flips. Sections
already registered by other evidence (wave 1 included) are skipped. Each section takes the component
and dependency tag of its first matching consumer window; that names one consumer, not exclusive ownership.

## Result (see [offline.log](offline.log))

- 134 new sections, 3,488 bytes, all raw-equal, from 77 consumer windows, all reached by LEA.
- By consumer owner: foundation 126 (116 vendored-crates, 9 rust-core, 1 rust-alloc), vaults 3,
  abci 1, action-dispatch 1 (vendored-crates), action-wire 1, evm-rpc 1 (vendored-crates),
  node-runtime 1 (vendored-crates). 125 come from the RE-001-i3925-p01-tls-write build, whose
  registered consumers are foundation/dependency code. Only 3 sections (78 bytes) are referenced by vaults
  functions: 0x64415e and 0x644174 from 0x2f13010, 0x7d3212 from 0x44ac610.
- Wave 1 census.py on vaults-inventory functions: `.rodata` references without a data window 167 before
  this packet, 164 after. `.data.rel.ro` 63 and `.data` 6 unchanged.

## Negative results

- All 33 harnesses built with `--offline --locked`, including two that failed in wave 1 (action-and-subaccount-serialize, perp-dex-state-json); the cause of the change was not investigated.
- The remaining 164 vaults `.rodata` references come from windows without a buildable harness
  (relocation-placement packets) or from merged/relocated sections this rule does not accept.

## Reproduce

```bash
bash research/work-items/RE-001-i3925-vaults-rodata-literals-wave2/build.sh "$TMPDIR/w2"
python3 research/work-items/RE-001-i3925-vaults-rodata-literals-wave2/replay.py --discover "$TMPDIR/w2"
python3 -m unittest tests.test_vaults_rodata_literals_wave2_115
```

Registration used `--register` as well, which writes [compiled.bin](compiled.bin), [records.json](records.json),
the `*-vaults-literal2.json` shards and the evidence digests in `research/data-windows.json`.
