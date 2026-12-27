# RE-001 #3911 · Who owns the AlertConfig diagnostic at `0x47613c0`?

**Transport, probable under R1 and T3.** The body holds the derive text
directly. Every identified read and write of this one-field configuration
converges on the rate limiter through a generic file tracker. The holder's
own line and field layout support transport. T3 alone gives probable
strength. This is a bounded owner recommendation for one body.

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `3a2ab957b183a2955a8848616ff36a956d078d9c`.
Addresses are ELF virtual addresses before loading, ends exclusive.

## What changed in the evidence

The [scope audit](../RE-001-node115-identity-gate-scopes/README.md) correctly
questions the reviewed T4 row. Its two registrations cannot independently
establish ownership. The [earlier holder check](../RE-001-i11362-alert-holder/README.md)
followed a JSON refresh and left the holder set open. This replay also traces
the disputed MessagePack diagnostic, both initial readers, both reload readers,
the two writer paths and the constructor's copy into the receiver. It checks
the incoming references for this set, including alternate error paths.

The [active shard](../../byte-windows/harness-rematch-01.json) still lists
`node115-harness-rematch-01-47613c0` under foundation/vendored-crates.
The [original compiler record](../RE-002-node115-harness-rematch-01/census.json)
at records[494] had four of six reference agreements. Its body agrees on
79/100 bytes, as in the generated catalogue and the audit. The active row
uses [prior target-assisted placement](../RE-006-i3911-transport-scope-placement/README.md)
and agrees on 100/100. [offline.log](offline.log) gives both hashes, offsets
and raw differences. No new placement, masks, byte credit, registry edit
or gate change. The component identity flag in research/progress.json is false.

## Binary observations

* The FDE is `0x47613c0..0x4761424`. At `0x47613cc`, LEA selects
  `0x6496320`. Its relative relocation points to `0x7e13c6` and its length
  is 33, exactly `struct AlertConfig with 1 element`. The next LEA supplies
  the Expected table at `0x6496330` with formatter `0x5c4f180`. The format
  at `0x44a7ff` says invalid length. The MessagePack reader calls this body
  at `0x4762aa4` and reaches it through `0x4761430`'s jump at `0x476146d`.
* All four decoders require length 27 and compare bytes 0–15 and 11–26
  against `0x451970` and `0x4558d0`. Together they cover
  `bucket_limit_mult_threshold`. Two additional bytewise comparisons at
  `0x47614a0` and `0x4810da0` cover the same key.

| File reader | MessagePack | JSON entry → decoder | Success destination |
| --- | --- | --- | --- |
| Initial `0x47735e0` | `0x4761d30` | `0x47798c0 → 0x477ad40` | `0x477e112` stores saved RDX at tracker +0x18 |
| Refresh `0x50dd140` | `0x4bd33e0` | `0x5257fc0 → 0x526d450` | `0x57d3420` stores RDX at tracker +0x18 |

* The constructor `0x4784130` formats the label `ip_rate_limiter_alert_config`
  for the tracker JSON path. At `0x4784354` it calls `0x477dea0` with output
  at rsp+0xc0. The default is 100. The save at `0x4773b90` and its pretty
  serializer `0x4783f20` use the remaining full key at `0x7e1c4f`.
  On initialization, XMM1 takes tracker bytes 16–31 from rsp+0xd0 via
  rsp+0x180 to receiver +0x38 at `0x478450b`. The high word lands at +0x40.
* Both resets (`0x59db700`, `0x59db990`) pass receiver +0x28 and Location
  `0x64b6f68` to `0x57d32a0`. Reload therefore updates +0x28+0x18 = +0x40.
  Four more offsets agree between construction and resets (+0x128, +0x170,
  +0x1a0, +0x1d0). Charge tests +0x28 and uses unsigned MUL at `0x59db5fb`
  with +0x40. MULSD at `0x59db525` uses the separate double at +8.

The reconstruction corroborates this distinction. [file.rs](../../../src/net-utils/src/rate_config/file.rs#L16)
extracts a u64 at line 58. [rate_config.rs](../../../src/net-utils/src/rate_config.rs#L61)
keeps that factor. [rate_limiter.rs](../../../src/net-utils/src/rate_limiter.rs#L68)
holds the optional source separately from the same-named f64 setting,
refreshes it at line 131 and multiplies at line 180. These are independent
models. Their names cannot establish the original Rust declaration.

## Applying the [rules](../RE-001-node115-ownership-rules/rules.md)

R1 applies before library classification. The complete type description
is inside this specialization. The reference screen finds no T1 base
instance. Only the pretty writer has two transport anchors within 20,000
bytes. Save lacks a right anchor. T2 requires two units. No own-file line
was found on an AlertConfig reader, writer or method.

For T3, look through the generic tracker. Its base lines travel. The two
reset methods themselves hold `net_utils/src/rate_limiter.rs:131:20`
at the receiver's tracker field. That file is absent from
[travelling-lines.tsv](../RE-001-node115-ownership-rules/travelling-lines.tsv)
and [components.json](../../components.json) assigns net_utils/* to
transport. This identifies the holder by its methods and state. Neither
the caller labels nor the reviewed row supply the decision. No other
holder or direct state carrier surfaced in this screen.

## Reproduce and limits

Static inspection used Python 3.12.14, Capstone 5.0.7 (x86-64 Intel) and
pyelftools 0.33. Replay uses only Python's standard library, reads the
pinned files and checks individual FDEs against the header and CIE.
Run from the repository root after including the packet. For an isolated
packet, pass `--root` with the absolute checkout path to verify.py.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-transport-alert-dec27
python3 -B "$d/verify.py" | cmp - "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier checks five name occurrences, five full keys, the SIMD spans,
bytewise visitors and 11 relative slots. The full .text screen tests E8/E9
and RIP-relative disp32 ending the instruction against 77 addresses.
It checks 93 references in 39 FDEs including 18 error helpers using the
short name's two formatters and the shared MessagePack dispatch slot `0x64eb118`.
The source screen checks direct Location LEAs in those FDEs and around
both writers. Seven in-memory changes after the digest check must fail,
including an equal-length AbciStateDe descriptor, wrong key half, swapped
reader, displaced constructor lane, base source, wrong reload store and
the floating-point field. A synthetic extra base user also fails.

The census covers these recognizable encodings. It cannot rule out erased
or inlined uses without these anchors, computed pointers, other instruction
forms or unrecognized holders. The next check is whether any such path
retains the same typed value outside the limiter. No captured program ran.
