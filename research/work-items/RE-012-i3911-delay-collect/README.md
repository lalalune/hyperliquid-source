# RE-012 #3911 | Delay report row collector 0x477cb30

Transport, Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses. No captured code executed.

## Result

One new window, [0x477cb30, 0x477d22c), a complete 1788-byte FDE. It is the
`Vec<(String, Delay)>::from_iter` that the delay report at 0x476be20 calls
at 0x476be55 (see [RE-012-i3911-delay-table](../RE-012-i3911-delay-table/README.md)).
The Map closure and the key rendering are inlined into it. The window is tagged
`rust-alloc` (alloc's SpecFromIter monomorphization), like the
[collapse helper](../RE-012-i3911-a-collapse/README.md) next to it.

The compiler output in [rebuilt.bin](rebuilt.bin) is 1788 bytes. All 1700 bytes
outside the 22 link fields agree with #115. 1704 bytes agree raw. Each field
resolves to the same role on both sides ([records.json](records.json)):

| Target | Role | Fields |
| --- | --- | ---: |
| GOT 0x64e0b00 to 0x1508b00 | location key formatter | 2 |
| GOT 0x64df480 to 0x6355830 | _rjem_malloc | 3 |
| GOT 0x64df4a0 to 0x635de30 | _rjem_sdallocx | 4 |
| GOT 0x64df498 to 0x141e264 | raw_vec handle_error | 3 |
| GOT 0x64df508 | memcpy | 2 |
| 0x4787e90 | RawVecInner do_reserve_and_handle | 1 |
| 0x4763bf0 | hashbrown RawIntoIter drop | 3 |
| 0x477c420 | drop Vec<(String, Delay)> | 1 |
| 0x63f0a50 | _Unwind_Resume | 3 |

The CIE, the LSDA call sites and the FDE CFA program (apart from trailing
DW_CFA_nop padding in the source) are the same. Flipping one bit in any of
the 1788 target bytes makes the comparison fail. Two builds give the same body.

## What changed against the delay-table packet

This crate is a copy of the delay-table crate with one change: the
out-of-line location formatter takes `self` by value
(`pub fn key(self) -> String` in [location/src/lib.rs](location/src/lib.rs)).
With `key(&self)` the collector is 1772 bytes and leaves out the store
`mov [rsp+0x18], r13` at 0x477ccf6 on the named-key path. Three spellings
of the named arm (`to_owned`, `String::from`, `into`) with `key(&self)` also
give 1772 bytes ([control.sh](control.sh), [offline.log](offline.log)).

## Interpretation and limits

* Inferred: the shared helper at 0x1508b00 (three callers, including
  0x477cb30) takes the 24-byte code location by value. Its own body is not
  compared or registered here.
* `src/net-utils/src/rw_lock.rs` still renders the key inline with
  `format!(..).replace('/', ":")`. That source does not produce this body.
  This packet's crate is the model that reproduces it. Moving the shared source
  to a by-value helper is left as a follow-up.
* Type and crate names are models (Site, Delay, location). The layout is the
  one the delay-table packet used.
* No gate changes.

## Offline replay from repository root

~~~sh
bash research/work-items/RE-012-i3911-delay-collect/build.sh
python3 research/work-items/RE-012-i3911-delay-collect/check.py
bash research/work-items/RE-012-i3911-delay-collect/control.sh
python3 tools/run_tests.py --only tests/test_transport_delay_collect_115.py
(cd research/work-items/RE-012-i3911-delay-collect && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: [Comparison](records.json) and [tests](../../../tests/test_transport_delay_collect_115.py).
- Test results: [Offline log](offline.log) covers two compilations, the crate tests and the negative controls.
