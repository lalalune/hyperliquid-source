# RE-001 #3906 foundation — collector UTC producer and clock thunk

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on d79bd67314dbe5a14e01119981b46357c70ba86d.

## Evidence

Change types: non-ui

Proof of change: The parent release build measured a 259-byte clock against
261 target bytes. A locked ThinLTO link of the actual node115-base library
with 16 Cargo codegen units still differs (264, retained in offline.log).
Two clean builds with two units instead reproduce the complete FDE shape.
These are sufficient settings for this comparison, not recovered build flags.

Runtime logs: From repo root with work/ present, run
`python3 -B research/work-items/RE-001-node115-foundation-utc-time/collector-clock/check.py`.
Compare stdout to offline.log and check regenerated compiler.hex and records.json.
build.sh records the exact compiler options. Neither probe nor target runs.
The parent parser requires full compiler FUNC symbols. Offsets index decoded
compiler bytes, before placement. records.json gives every signed rel32
calculation (VA plus addend minus field address). No other masks or edits.

Test results: 0x1567a40..0x1567a46 (base time::utc_now) matches 2/6 raw,
6/6 placed. The collector at 0x4e3dfca calls the same slot 0x64e0990
directly, independently of the wrapper. See RE-008-node115-latency-ema-projection/
collector-sample for its decoded FDE and test. Chrono 0.4.38 Utc::now at
0x1629690..0x1629795 matches 225/261 raw and 261/261 placed, including
calls to Timespec now/subtraction, CE conversion and both panic paths.
One changed opcode per body and ten individual changed displacement bytes
fail equality. Destination VAs are observed bindings, not linker predictions.
Only the wrapper is a possible new interval, and ownership of a six-byte
thunk is tentative. Replace the existing dependency comparison if reviewed.

The message and pre-relocation vtable storage agree. Both Location line
and column pairs agree (97:58, 98:76), but filename lengths differ (38 vs
62). No data identity or full gate claimed. The error vtable slot at
0x6405558 resolves to 0x1629420. Next test its formatter against the
compiler's SystemTimeError implementation and inspect the nested call.
