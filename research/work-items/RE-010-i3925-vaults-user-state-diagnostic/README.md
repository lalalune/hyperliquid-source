# RE-010 #3925 | Vault UserState diagnostic at 0x41ca680

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7b29fb7fd7. Can the differing callee of the 120-byte copy be
identified from an independent caller and a typed Rust instantiation?

## Evidence

All addresses are ELF VAs, end exclusive. In the complete
0x44a97b0..0x44aad40 FDE, 0x44aa33b loads the adapter into the
last argument pair. The LEA at 0x44aa352 selects 0x43f417, a format
template with ledger_change, basis_change, commission_usd,
user_ledger_change and finally user_state. Its bytes are in records.json.
At 0x41ca697 the adapter selects the double-reference formatter at
0x44dbab0. Its four names, offsets and field vtables were established
in [debug tables](../RE-010-i3925-vaults-debug-tables/). This identifies
the displayed record. The original type aliases and exact reference
spelling remain inferences.

The Rust probe specializes the existing LimitedDisplay Debug method
on a double reference to the existing vault UserState model. It limits
output to 10,000 bytes, clips a partial UTF-8 code point and requests
a five-byte suffix on exact exhaustion. The suffix call at 0x41ca6f0
uses the destination formatter's dynamic write_str slot at +24.
That destination is separate from the local limiting writer below.
The branch at 0x41ca6c7 bypasses the suffix after a formatting error.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0 (59807616e),
Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33. Start with two empty
output directories. The existing locked manifest supplies chrono 0.4.38.
Only the compiler and offline checks run. Neither ELF is executed.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-user-state-diagnostic
m=research/work-items/RE-010-i3925-vaults-address-abi/harness/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/v75/d1 work/v75/d2; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 build -p chrono --offline --locked \
    --release -j 5 --target x86_64-unknown-linux-gnu --target-dir "$d" --manifest-path "$m"
  bash "$p/build.sh" "$d" "$d/out"
done
python3 "$p/check.py" work/v75/d1/out work/v75/d2/out >work/v75/replay.log
cmp "$p/offline.log" work/v75/replay.log
python3 -m pytest -q tests/test_abci_diagnostic_placement_115.py
python3 -m pytest -q tests/test_vaults_i3925_debug_literals_115.py
```

## Implementation and comparison

Both ThinLTO builds with two codegen units and checked overflow agree
on the linked ELF and extracted sections. All STT_FUNC sizes match
their complete .text FDEs. Each CIE and FDE agrees after moving the
CIE backlink and initial PC. None has an LSDA.

| ELF interval | Role | Object equal | Placed equal | Fields |
|---|---|---:|---:|---:|
| 0x41ca680..0x41ca6f8 | Limited diagnostic | 101 | 120 | 5 |
| 0x44dbab0..0x44dbb55 | UserState | 126 | 165 | 10 |
| 0x14cd3b0..0x14cd3f9 | write_str | 73 | 73 | 0 |
| 0x41c6bb0..0x41c6cab | write_char | 251 | 251 | 0 |
| 0x41c6cf0..0x41c6d03 | write_fmt | 11 | 19 | 2 |

Blank the outer FDE. Wrappers at 0x41ca600, 0x41ca700 and 0x41ca800
agree on the last four destinations. The typed inner object has a
unique masked hit. Its object hash and ten fields match the earlier
vault rebuild, whose predictions are reused. Read the three method
pointers from RELATIVE relocations of the 16-byte, align-8 writer
vtable at 0x6482698. The two write_fmt fields use the same table
and core::fmt::write slot as the wrapper. Slot 0x64df6f0 resolves
to 0x1680500. This checks the table's consistency with the compiled
methods. The writer address selection uses the target table itself.

Each object mask covers only four bytes per recorded relocation.
Placement uses destination plus addend minus field VA. All 628
bytes agree without masks after placement. The 0x41ca800 String
substitution fails, as do shifted starts, truncation and displacing
each binding. Single-bit changes at every byte only pass masking
inside fields. See object.bin, placed.bin and records.json for
sections, offsets, relocation types and frame bytes. Use --write to
regenerate them. The previous registry comparison against a linked
String sibling had 110 of 120 equal bytes.

## Additional regression check

On base 7b29fb7fd7, `python3 -m pytest -q tests/test_exact_copy_registration_115.py`
passed two tests and failed test_registry_matches_records at a separate
copy, 0x3c6f090. Its component reads foundation while the test expects
bridge. The checks above compare the historical ABCI source directly
and verify all 120 bytes of its placed String sibling at 0x41ca800.

## Results and limitations

Only the 120-byte adapter is the subject. The four other bodies are
supporting comparisons and all five intervals already have entries.
No gate or registry edit. The existing exact-copy registration test
requires the historical source under its copy ID. The vaults registry
writer replaces by unchanged ID, so this packet retains the separate
typed placement. The full caller, dynamic output sink, transitive
formatting code and component denominator remain open. Next compare
the arguments assembled in 0x44a97b0 with the recovered adapter.
