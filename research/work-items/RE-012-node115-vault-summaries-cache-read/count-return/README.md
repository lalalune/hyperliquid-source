# RE-012 #3921 | Does the cached vector length reach the refresh decision?

Info API, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and Rust reference 6362725fd1021d69abd3f9fa8c5ea31672c74212.
Changes confined to this directory. The future-ready replay injected both
counts at the comparison. Here only the live result is supplied in RDX.

## Reproduce

Linux x86-64, Python 3.12.3, GNU objdump 2.42, rustc 1.95.0
(59807616e). From repository root run

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/count-return
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_info_vault_summaries_select_115
```

## Evidence

ELF VAs and exact FDE digests in offline.log. See ../disassembly.llvm.txt
and return.txt. After future initialization through 0x2969382, resume at
0x296942d for the R12 save and skip box destruction to 0x2969470.
The call at 0x29694af passes cache +0x130 and cache separately.
Zero at +0x150 selects the tail jump at 0x29b87cc. With +0x128 set to
1000000000, +0x6c8 zero and synthetic elapsed tag one, the payload
acquires one reader, reads +0x6c0 into R14 at 0x2a42632 and releases
it. The test checks the whole restored header. At 0x2a4295f R14 goes
to RAX before the saved registers are popped. The return reaches
0x29694b4 with the original live count still in R12.

- Change types: non-ui
- Test results: 75/75 per locked release build, three selector tests passed.
  Base make verify failed on src/exchange/src/perp_trade_limits.rs digest.
  Base make catalogue-check failed with Comparison evidence must be hash-pinned.
- Proof of change: branch.rs calls the existing info-api VaultSummaryCache
  refresh method with spare capacity. The callback count predicts the
  interpreted destination for 25 pairs times three initial lock words.
  High-word differences cause refresh. Extreme counts are register probes.
  The empty callback result is unused.
- Runtime logs: offline.log lists cached, live, callback count, initial
  lock word and destination. Four mutations change the length source,
  release delta, returned register and branch sense. Each is rejected.

Only Rust runs natively. Timer calls are stubs and the byte-checked XADD
is modeled locally without contention. No scheduler, tracked metrics,
refresh construction, normalized bytes, window registration or gate.
Next trace the live count through both poll vtables.
