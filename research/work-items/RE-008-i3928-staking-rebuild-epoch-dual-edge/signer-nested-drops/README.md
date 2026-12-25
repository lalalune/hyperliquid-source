# RE-008 #3928 — follow the signer error model's local destructor edges

Component staking, Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `440ee96ffbb1aede7507657cac83669ffecafd4c`. Static analysis only.
This extends the sibling signer-error-dispatch comparison in its own
Rust archive. It changes no runtime source, registration or gate.

## Observations

The previous comparison stops at the local references in the 842-byte
error destructor at ELF VA 0x36dae30. This replay resolves both STB_LOCAL
definitions in the **same object** as that destructor. The first check
assuming five E8 instructions failed. Four transfers are E9 tail jumps.

| Target FDE, exclusive end | Incoming VAs | Raw | Outside RELA |
|---|---|---:|---:|
| 0x36db3e0..0x36db4ae | jumps 0x36daf64 and 0x36dafb5, call 0x36daff4 |186/206|186/186|
| 0x36dfe60..0x36dff42 | jumps 0x36db021 and 0x36db12f |210/226|210/210|

Zero raw-equal, two relocation-qualified, zero unmatched among the two
additional bodies. Only four bytes per recorded RELA field are excluded.
Both helpers reference the allocator slot 0x64df4a0 (RELATIVE to 0x635de30)
and _Unwind_Resume at 0x63f0a50 (PLT to JUMP_SLOT 0x64ee178).
Source symbols identify std::io::Error and the RE-005 model's nested T.
Their original type names are inferred. See RE-005-node115-error-drop-glue
for prior separate comparisons and the parent focused-records.json for
the signer catalogue and empty seed record.

## Evidence

Change types: non-ui

Test results: From repository root on Linux x86-64 with rustc 1.95.0,
GNU ar 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 run

```bash
d=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge
bash "$d/signer-error-dispatch/replay.sh"
python3 -B "$d/signer-nested-drops/check.py" >work/i3928/nested.log
cmp "$d/signer-nested-drops/offline.log" work/i3928/nested.log
sha256sum -c "$d/signer-nested-drops/MANIFEST.sha256"
```

The measured run used --reuse-deps with the preceding vendored offline
build. The sibling pins the generated MIT model, Cargo manifest and lock
inputs and builds twice with ThinLTO, four CGUs and threshold 160.

Proof of change: check.py requires the exact sibling comparison log, checks
both additional indexed FDEs, decodes both complete bodies and rejects
truncations, 396 individual unmasked bit flips and redirects of all five
incoming and nine outgoing fields. Every source and target byte is retained.

Runtime logs: offline.log and validation.log. The base run of make doctor and
make verify passed at 7f21f18d2f. Base make catalogue-check reported
overlapping registry windows. No combined-tree pass is claimed.

## Remaining gaps

These are shared cleanup paths for other error payloads. Neither signer
miss needs these helpers. No additional live signer behavior is claimed.
The indirect transfers at 0x36db41e, 0x36dfeab and 0x36dfedc, allocator and
unwinder implementations, exception metadata and whole-node identity remain
open. Next compare the two local FDEs' CFI and exception tables from this
same archive to distinguish text agreement from unwind agreement.
