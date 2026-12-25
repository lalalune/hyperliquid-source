# RE-010 #3924 · Blind relocation placement of two action-dispatch windows

- Component: `action-dispatch`.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed, never run.
- Toolchain: rustc 1.95.0, thin LTO, overflow checks, x86-64 Linux. Nothing built is run.
- Claim: observation. Both windows were already registered as equal outside relocations. This packet places their
  relocation fields without reading them in #115, and the registry entries now name [placed.bin](placed.bin) with no
  masked field. No gate changes.

## Result

Two windows, 1,434 bytes, equal #115 in every byte after placement ([records.json](records.json), [placed.bin](placed.bin)).
Before this packet, 42 of the 804 action-dispatch windows were raw-equal.

| Window | Bytes | Function | Harness | Fields by rule |
| --- | ---: | --- | --- | --- |
| `0x231aec0` | 360 | central client-ID cancel conversion, `Vec<Row>` from `Map<IntoIter<Request>, _>` | RE-027-i3924-central-cancel-collector `crate/` | content 5 |
| `0x2c36330` | 1,074 | AgentSendAsset preparation, central copy | RE-010-node115-i3924-send-asset-prepare `probe/` | content 5, unanimous 6 |

## Method

Rules, build and checker are those of [the fifth transport wave](../RE-006-node115-transport-4of4-dec24-raw-equal-wave5/README.md)
(`alone.py` over `deep.py` of the third storage wave, over `raw_equal.py` of the first transport wave). Both windows are
`0xCC` in the image used for every lookup. The packet sources are compiled unchanged, twice, with an empty `CARGO_HOME`,
`--offline --locked`. Neither lock file names a registry.

One addition in [verify.py](verify.py): the zero-dependency allocator shim `jem_abi.rs` of
RE-002-i3929-sysroot-btree-fromiter-census names its entry points `_rjem_je_<name>`, and `deep.py` maps only
`_rjem_<name>` to the registered jemalloc function `<name>`. The alias maps both forms. Without it the shim's stub
bodies were looked up by their code, and `near-ref` chose wrong GOT slots for `malloc` and `sdallocx` in `0x231aec0`.
The record still names the field's rule as `content`.

The six `unanimous` fields of `0x2c36330` are its calls to the stand-in callees in `sx::ext`. Every unmeasured #115
function with the code of a compiled user of the same callee names one address, and the check reads those places again.

## Corruption controls

`--self-test` rejects 13 corruptions: one bit of a placed value, of the compiled code and of placed.bin (both windows), a moved and a
removed field, an empty rule name, a moved window start, a shortened window, a changed unanimous value, moved unanimous
places, and an unblinded image. The control that removes the unanimous places is rejected by a type check in
`require` (an empty list is not a bool), not by the placement check itself.

## Tried and not placed

The same placer was run on every action-dispatch packet with a Cargo harness. None of these windows is in this packet:

| Windows | Outcome |
| --- | --- |
| `0x231d1c0` (RE-027), `0x231cae0` (RE-028) | `near` picks the wrong `drop_in_place<Vec<Option<Error>>>` copy |
| `0x5132e10 0x5132e70 0x51332c0 0x5133320` (dispatch-low-row-guards) | `unanimous` names the wrong `try_process` |
| `0x557d3e0` (timed send-asset copy) | the probe does not compile its timed form |
| `0x2c506f0` (RE-026), `0x2cf9c20 0x4d52900` (kind lists), `0x2c32660 0x5575080 0x5575380` (indexed item step) | a section-relative callee field is not placed |
| approve-agent-entry, l1map-keys-collect, gov-propose-handlers, success-data-fields, state-reply-fields | the harness lock file names a registry, so it is not built |

The 443 windows that relocation waves 1 and 2 placed only in part come from rustc-driven harnesses, mostly the
timed/recording wrapper waves. None of them is tried here.

## Reproduce

    p=research/work-items/RE-010-node115-action-dispatch-raw-equal-wave1
    python3 -B $p/verify.py --self-test             # seconds, no compiler
    python3 -B $p/verify.py --rebuild --self-test   # 2 harnesses twice, about 90 seconds
    python3 -m unittest tests/test_action_dispatch_raw_equal_wave1_115.py

[offline.log](offline.log) is the output of the second command.
