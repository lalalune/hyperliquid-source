# Consensus heartbeat and latency decay, node #115

RE-008, issue #3926. Linux x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

One complete FDE, `0x5a72580..0x5a728ce`. The
[binary inventory](../RE-008-node115-consensus-binary-inventory/inventory.tsv)
places this function in consensus. It updates the tracker used by the
heartbeat and latency tables. The [earlier projection](../RE-008-node115-latency-ema-projection/)
describes how a query consumes those values.

| Comparison | Equal bytes | Total |
| --- | ---: | ---: |
| Unplaced Rust object | 789 | 846 |
| Outside 16 compiler fields | 782 | 782 |
| After target-assisted placement | 846 | 846 |

The independently built unplaced object agrees byte for byte with the
846-byte candidate at offset zero of [the timed EMA submission](https://github.com/lalalune/hyperliquid-source/pull/48961).
Its SHA-256 is `02a9b9de3f5e684627e8df158970028e600ddf22d17fe4fa03214e32b99b86dc`.
The [timed EMA registry row](../RE-008-i3926-timed-ema/windows.json)
uses this packet’s placed bytes and keeps its original object and field
list under `prior_candidate`. Both builds cover one function. The frame
range, CIE, CFA program and exception metadata reported by the unwind reader
agree. No helper implementation, whole-module identity or gate is claimed.

## Source

[ema_tracker.rs](base/src/ema_tracker.rs) adapts the repository's
[EMA projection](../../../src/node115-base/src/guards/ema.rs). The caller
supplies borrowed times. The cutoff and reference plus 30 seconds are strict
bounds. A time equal to the last accepted one is allowed. The first sample
has unit weight. The elapsed-time calculation takes the signed whole seconds
and subsecond remainder before converting either to floating point. An
invalid or negative quotient becomes zero before negation and exponentiation.

The two time fields at offsets 24 and 40 are distinct. Only the inner time
contributes to the elapsed value. The assertion at line 41, column 13 and
the relative source path are deliberate choices to check the recorded Rust
panic location. The artifact does not establish the original source spelling.

## Assertion data

The PC32 operand at +824 resolves to 0x466da7. The instruction at +835
passes a byte length of 29 to the panic call. The registered interval
0x466da7..0x466dc4 excludes any adjacent string or terminator.
[assertion.bin](assertion.bin) is the decoded content of the +824 field in
the [timed build](../RE-008-i3926-timed-ema/records.json). Its bytes also
agree with the constant checked by this packet's Rust rebuild.
The filename and source location are separate objects already registered
under foundation. No change is made to those records.

## Reproduction

With the pinned artifact installed as data and the Rust 1.95.0 toolchain
with x86_64-unknown-linux-gnu standard library, run from the repository root.

```sh
p=research/work-items/RE-008-i3926-ema-observe
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_consensus_ema_observe_115.py
```

[build.py](build.py) uses the locked, vendored chrono 0.4.38 and
saturating addition helper from [within-day](../RE-001-i3920-dexreg-within-day/).
It builds a Rust static library with ThinLTO and extracts the complete
post-optimization function symbol, field list, constants and unwind program.
No application executable is built or run. The static-library build matters
because the date addition crosses crate boundaries. A local object-only build
left the call out of line.

## Placement limits

Five GOT slots are identified by unique relocations to selected helper FDEs.
Those helper roles and extents are measured inputs. The sixth indirect call,
exp, uses the dynamic symbol table. The remaining fields use compiler data,
including three references to the same maximum timestamp with distinct
addends. The 16-byte sign mask has one aligned occurrence. The assertion
text, filename and location are checked against the artifact.

For 1.0, 1e9 and infinity, there are 47, 15 and 3 aligned candidates.
The unique smallest span covering one of each is 1,376 bytes. This is a
build-specific heuristic, developed after examining this artifact.
The replay writes only the compiler's 16 signed 32-bit PC-relative fields.
A control denies all reads of executable text until the final comparison.
