# RE-010 #3924 scheduleCancel range error, part-action-dispatch-09

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `120f0989056f10690d71bf72f5fde8537d040ba5`.
Only the independently authored Rust runs. The ELF is static input.

## Observations

The verifier reads the two .eh_frame records with their shared signed PC-relative
CIE, disassembles the entire extents and checks local jump destinations against
instruction boundaries. See [offline.log](offline.log) for raw bytes and xrefs.
In the request core, r8 reaches r12 and then [rsp+0x20]. After the volume and
presence tests, unsigned above at 0x2c2cbec and zero after the date call at
0x2c2cc1f both reach 0x2c2cf17. The call at 0x2c2cf21 passes that saved
word by address. Helper 0x1567a50 supplies its pointer and the relocated
0x1689420 formatter, a 37-byte prefix at 0x433746 and a single format slot.
It uses wrapper 0x14ce760, calls 0x14cbdd0, writes the returned pointer at
+8 and writes discriminant 1. Thus on normal return the caller skips the
zero-discriminant continuation, stores 0x89 and forwards that pointer at +8.

## Inference and scope

This connects the [request projection](../RE-010-node115-schedule-cancel-source/README.md)
to the [shared timestamp formatter](../RE-001-node115-foundation-bucket-timestamp/README.md).
The unsigned Display identification relies on the existing sysroot binding at
0x1689420. The longest message is 57 ASCII bytes, within the 10,000-byte writer.
The local crate uses only std and node115-daycount-date. Moment still validates CE
days, Volumes still gates admission and Tracker still owns collection and reset.
The new diagnostic.rs adapter calls request once and renders only when
the actual outcome is TimestampOutOfRange. The test and probe include it
by path. It is not exported from lib.rs or wired into hl-node, which still
consumes only native_tag(). An initial direct enum change failed make verify
because the earlier source packet pins lib.rs and tests/contract.rs. Those
edits were reverted and the earlier manifest remains intact.
Allocation, error object layout, unwind,
wire presentation, cancellation ordering and compiler identity remain open.
No new registerable window or gate credit. The helper was already registered.

## Evidence

Change types: non-ui

Test results: Six integration tests passed including 14,000 state vectors.
[tests.log](tests.log) records the base and tools. Replay from repo root.

```sh
p=research/work-items/RE-010-node115-part-action-dispatch-09-proof
s=src/node115-schedule-cancel
make doctor
make verify
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$s/Cargo.toml" --target-dir work/ad09
python3 research/work-items/RE-010-node115-schedule-cancel-source/verify.py
python3 "$p/verify.py" >work/ad09/replay
cmp "$p/offline.log" work/ad09/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: An initial direct-method probe build failed E0599 on timestamp_diagnostic
at ee38fbde8dec62a8a014d28f7267553dfddc16a7 (same crate as tested base).
The unit variant lost the input. Now the probe compares actual Rust output
with the ELF prefix and unsigned decimal input across both bounds, 2^63
and u64::MAX. Below threshold the volume error wins. At threshold the last
valid millisecond reaches the count guard and five invalid inputs preserve
their distinct messages. All 12 leave an existing entry untouched.

Runtime logs: [offline.log](offline.log) includes the rejected post-digest
mutation of the argument displacement from 0x20 to 0x28. The mutated bytes
still decode and pass jump checks. No captured execution or normalization.
