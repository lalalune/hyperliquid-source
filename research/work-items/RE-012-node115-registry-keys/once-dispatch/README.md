# RE-012 #3911 | Distinguishing the TCP once callbacks

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 45f7ae21fb6ff961788b1c13e01143f1d6a032cb. ELF virtual addresses.

## Evidence

- Change types: non-ui
- Test results: Both Rust 1.95.0 ThinLTO builds agree on eight complete sections, four table pairs and six initializer comparisons. Python 3.12.3. All 24 shifted operands and 572 byte mutations fail.
- Proof of change: [Results](results.json) preserve target bytes, field values, matched FDEs, raw and relocated tables and the initializer mismatches.
- Runtime logs: [Static replay](offline.log). No captured node or probe execution.

## Reproduce

Use the [two locked builds](../getter-placement/README.md#reproduce),
same unchanged source, flags and dependencies. From repository root run

```bash
q=research/work-items/RE-012-node115-registry-keys/once-dispatch
python3 -B "$q/replay.py" work/g3911a work/g3911b >"$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Placement and dispatch

Follow both getter object references to the tables and their R_X86_64_64
method references. Bind the once.rs location by registry family and
unwrap_failed and panic_poisoned by GOT slot. Apply signed PC-relative
fields with no masks. Each 47-byte task method has two hits among 127
same-size text FDEs. Each 96-byte registry method has two among 312.
The shim and closure share compiler bytes. Exchanging their addresses
still passes the code test but fails the #115 RELATIVE addend at each
cell. Method identity depends on table order and compiler symbols.

| Table | Shim +24 | Closure +32 | Decoded placed.hex offsets | Initial storage → function |
|---|---|---|---|---|
| 0x6497340 | 0x47808f0 | 0x4780400 | 0, 47 | 0x64fdc60 → 0x4780990 |
| 0x6497368 | 0x4780840 | 0x47803a0 | 94, 190 | 0x64fdc20 → 0x4780920 |
| 0x6497518 | 0x4783390 | 0x4783080 | 286, 333 | 0x64fdcb0 → 0x47833c0 |
| 0x64974d8 | 0x47831e0 | 0x4783020 | 380, 476 | 0x64fdcc0 → 0x47834c0 |

The task path tail-jumps through [rax] at +26. The registry path calls
through [rbx] at +34 then stores the 56-byte return at offsets 48, 32,
16 and 0. Both clear the captured pointer before the null and poison
branches. Initializers are inferred first-use destinations from static
storage. Dynamic execution and scheduling remain unverified.

## Results and limits

Upgrade the eight existing transport node115-tcp-keys-<hex VA> rows
above, retaining sysroot provenance. Raw equality 476/572 becomes
572/572 after placement. Both 97-byte mutex sections agree with the
[previous inputs](../../RE-012-node115-tcp-stream-polls/), already
[placed separately](../../RE-002-node115-tokio-tcp-counters-link/).
No duplicate credit or gate request. Traffic task code measures 308
or 294 against 280 bytes and LZ4 measures 231 or 245 against 254.
Next isolate the configuration lookup and spawn edges in these two
unmatched initializers. Reporter polls and reconnect remain open.
