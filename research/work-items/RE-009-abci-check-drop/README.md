# RE-009 #3923 · Cleanup of the nested action check result

ABCI on Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 2eca9c4794. Can one build explain both check sites, including
the inner switch and the two nested tail jumps? Static only. No gate change.

## Observed path

ELF virtual addresses, exclusive ends. [census.json](census.json)
contains instruction bytes, FDEs, relocations, table data, CFI and LSDA.
Follow the [nested workers](../RE-009-abci-nested-job/README.md)
past their action check calls.

| Worker call | Check | Result producer | Cleanup call |
|---|---|---|---|
| 0x5b3c490 | 0x5921e20 | 0x4d90ba0 | 0x592226e |
| 0x5b361e0 | 0x5921480 | 0x4d90d40 | 0x59218ce |

Both checks compare the 16-bit tag at rsp+128 with 418 at +0x408.
Inequality branches to +0x446 and passes the slot address to 0x5951270.
Equality bypasses this destructor. The inferred type is a shared node
error. The existence of callers outside ABCI precludes exclusive ownership.

| Role | Full FDE | Raw equal | Outside fields | Fields |
|---|---|---:|---:|---:|
| Error | 0x5951270..0x595159f | 768/815 | 751/751 | 16 |
| Nested T | 0x5957380..0x5957460 | 212/224 | 208/208 | 4 |
| I/O | 0x5951a20..0x5951aee | 191/206 | 186/186 | 5 |

Only the first two windows are new. Error follows the allocation of
[status-drop](../RE-009-abci-status-drop/README.md). T is rust-core
dependency credit following [signer cleanup](../RE-009-node115-abci-signer-cleanup/README.md).
The latter packet excluded this T because its parent selects 0x2311590.
Here both tail displacements (+0x1f1, +0x2e5) select 0x5957380.
Both T copies have identical external destinations. Redirecting both
tails to the sibling passes masking and fails full placement. The outer
body is unique among same-size FDEs. Three I/O transfers (+0x119, +0x16e,
+0x1c4) bind one of 77 qualifying bodies. It already has a registry entry.

## Implementation and comparison

[main.rs](main.rs) keeps Error and T addressable. Use the MIT
[RE-005 tags](../RE-005-node115-error-drop-glue/candidate/src/tags.rs)
with the status-drop alignment and 13-word filler. Omitting the Inner
root allows its dispatch to inline. The four tables have 156, 26, 36
and 7 entries at 0x9371d8, 0x937448, 0x9374b0 and 0x937540. The last
two appear in reverse order in code. Tag 192 selects the seven-way
table at +0xf1. Tag 352 reads the byte at +16 at +0x19b. Inner tag
15 branches to +0x1e7, passing +32 to T. Inner tag 34 tests the size
at +64 for signed positivity. T tag 23 has the same guard at +8.
With eight local CGUs, the same model gives 842 and 226 bytes,
failing both extent checks. I/O stays at 206.

[bodies.bin](bodies.bin) contains complete unplaced STT_FUNCs.
Exclude only actual four-byte PC32, PLT32 and GOTPCREL fields. Replay
S + A − P against the observed bases in text and back from all 225
table entries to decoded boundaries. Verify the allocator RELATIVE slot
and unwind PLT import. Shifting each base, shifting a section or flipping
one bit in each placed byte fails equality. After personality binding to
0x5cad7b0, CIE and LSDA agree. The T reference has four extra trailing
DW_CFA_nop bytes. Other CFI agrees exactly.

## Reproduce

Linux x86-64, Python 3.12, pyelftools, Capstone, rustc 1.95.0, LLVM 22.1.2.
[verify.py](verify.py) uses the RE-012 info-error-cleanup-115 Cargo files
and ELF reader. Cache locked dependencies first. Fresh work directories,
offline release builds, four jobs, checked overflow, ThinLTO, opt-level 3,
one local CGU and cold call-site threshold 80. No target or probe execution.
From the repository root, compare two builds with [offline.log](offline.log).

```sh
d=research/work-items/RE-009-abci-check-drop
rustfmt +1.95.0 --edition 2021 --check "$d/main.rs"
for root in work/check29a work/check29b; do
  taskset -c 0-3 python3 -Bu "$d/verify.py" "$root" >"$root.log"
  cmp "$d/offline.log" "$root.log"
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_action_wire_error_drop_glue_115
```

Initial capture adds --write. To register once on the baseline with the
packet present, run `bash "$d/register.sh"`, stage the packet and run
`make catalogue`.

## Open

The names, filler payloads and compiler settings are hypotheses. Dynamic
drop vtables, allocator internals, other callers, executable layout and
full ABCI identity remain open. Next isolate the shared 0x55ffa50 lookup
before the result producers in these same checks.
