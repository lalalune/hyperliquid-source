# RE-010 #3924 · Approve-agent entry handler, three router copies

- Component ID: action-dispatch (issue #3924, `[medium]` item "small handlers that have three copies of one size": approve_agent3).
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: origin/main `1cf1ea6e38`. Static ELF reads and offline rustc 1.95.0 builds only; the node was not executed.
- Claim status: three complete FDEs are relocation-qualified (all non-relocation bytes equal). Names and value types are inferences.
- Scope: the three handler bodies only. Callees, wrappers, CFI and the parse/approve functions are not compared here.

## Evidence

ELF VAs, exclusive ends. The wrapper column is the approve_agent3 (action 1) entry wrapper from
[the entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv); `verify.py` finds its direct call to the handler.

| Copy | Handler FDE | Wrapper | approve callee | Raw equal | Non-relocation equal |
|---|---|---|---|---:|---:|
| central | 0x2cf0c40..0x2cf108e | 0x2c05c70 | 0x2c75620 | 1,056/1,110 | 1,054/1,054 |
| timed | 0x532f3a0..0x532f7ee | 0x553a100 | 0x560c770 | 1,055/1,110 | 1,054/1,054 |
| recording | 0x532ef40..0x532f38e | 0x5548310 | 0x560b9f0 | 1,055/1,110 | 1,054/1,054 |

Observations (all three copies decode to the same instructions; the state field at +0x60 is not shifted in the recording copy):

- Entry copies the 20-byte agent address from action +0x40 to the stack before any test.
- The name is an `Option<String>` at action +0 (None is the capacity niche 0x8000000000000000).
  A name longer than 100 bytes (`cmp $0x64; jbe`) returns error word 0x158 at reply +0x10; the qword at reply +0x18 is the
  action pointer, a stale payload (see below). An absent or empty name takes the default path.
- A non-empty name of at most 100 bytes goes to GOT slot 0x64e7fa0 (RELATIVE 0x44b7020) with its pointer, length and a
  pointer to a stack copy of the 12-byte time at state +0x60. Its result word 0x1a2 is Ok with a 24-byte optional name and a
  12-byte time; any other word is copied as a 112-byte error.
- Default path: the time at state +0x60 plus 604,800 s (f64 at 0x4592f0, through GOT 0x64e0f70 → 0x15ed960), saturated to
  the value at 0x4679d0 (`ded6ff7f 7f510100 ffc99a3b`, chrono `NaiveDateTime::MAX`) on overflow, then the same addition again.
  That is 14 days, as in `src/action-dispatch/src/agent.rs`. The addition inlines chrono 0.4.38 `checked_add_signed` with
  GOT calls to `NaiveTime::overflowing_add_signed` (0x64e0f78 → 0x162a9a0) and `NaiveDate::add_days` (0x64e0aa0 → 0x16290d0,
  see [RE-013-i3924-fee-trial-days-later](../RE-013-i3924-fee-trial-days-later/README.md)). The name is None.
- Both paths call the copy-specific approve function directly with (reply, state, caller, &agent, name by value, time by
  value). Word 0x1a2 gives reply byte 0xe; otherwise the 112-byte error is copied and the reply byte is 0xf.

## Implementation and comparison

[probe/](probe/) is an MIT Cargo workspace: `base` holds the seconds conversion of
[RE-001-i3917-bridge-retain-predicates](../RE-001-i3917-bridge-retain-predicates/README.md) (from
`src/node115-base/src/cadence.rs`), `support` its `add_seconds`, and `agent` the handler model (cdylib, chrono 0.4.38
from `src/node115-base/vendor`, rustc 1.95.0, opt-level 3, overflow checks, thin LTO, 16 codegen units). Three
monomorphs (state markers A, B, C) give one body per copy because each copy calls its own approve function.

What decided the shape (each a bounded result of local variants, not recovered source):

- `agent: &Address` with the copy made at entry, and the time passed by value: by-value address or `&until` add or move copies.
- `let n = n.as_str();` before the time copy: otherwise the pointer load is scheduled after the time copy.
- One `Result<Option<&String>, ActionError>` local written as Ok first; the length error overwrites only the tag, so the
  error keeps the name reference as stale payload (the mechanism found in RE-010-node115-venue-name-handlers).
- The emptiness test in the `else` arm of the length test. The negative control moves it after the `?`
  (`r?.filter(|n| !n.is_empty())`): same length, but bytes 259 and 261 differ (`cmp $0x65; jb` instead of
  `cmp $0x64; jbe`), because the error block is then next in IR order when instruction selection inverts the branch.

[bodies.bin](bodies.bin) holds the three unplaced compiler bodies (1,110 B each, offsets 0, 1,110, 2,220).
[records.json](records.json) binds each of the 14 relocation fields per copy: four GOTPCREL call targets (RELATIVE
slots, each an FDE start), eight PC32 data fields checked by content (week constant, `NaiveDateTime::MAX`), and the
PLT32 approve call (an FDE start, distinct per copy). Shared symbols reach one destination in all copies. Every
single-bit mutation of each non-relocation byte is rejected (8,432 per copy).

## Reproduce

```bash
p=research/work-items/RE-010-node115-approve-agent-entry
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"            # committed bodies vs #115
python3 -B "$p/verify.py" --build    # two offline rebuilds + negative control (needs cargo +1.95.0, ~15 s)
python3 -B -m pytest -q tests/test_action_dispatch_approve_agent_entry_115.py
python3 -B tools/byte_window_overlaps.py
```

[offline.log](offline.log) has the output and tool versions.

## Results and limitations

Three new windows in `fp-action-dispatch`, 3,330 B, 3,166 raw-equal, 168 relocation bytes, all non-relocation bytes equal.
Not compared: the approve functions 0x2c75620 / 0x560c770 / 0x560b9f0, the name parser 0x44b7020, the CIE/CFI of the
three FDEs, and the wrappers' handling of the reply. The error enum and success layout are the stand-ins of
RE-010-node115-venue-name-handlers. No gate change. Next: the approve functions (same-size check across the three copies),
then the parser 0x44b7020.
