# RE-002 #11389 p12: drop of the profiled-lock `Sites` map (0x2a03490)

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF VAs, exclusive ends.
Static analysis and compilation only; neither the node nor the harness is run.

## Result

One complete .text FDE, newly registered in
[dep-p12-profile-sites-drop.json](../../byte-windows/dep-p12-profile-sites-drop.json):

| FDE | Bytes | Raw equal | Equal outside fields | Fields | Body |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x2a03490..0x2a03665 | 469 | 441 | 441/441 | 7 | std hashbrown `<RawTable<(CodeLocation, Observer)> as Drop>::drop` |

It is relocation-qualified, not raw-equal. All seven fields decode to the referent the harness names
([offline.log](offline.log)): the rolling record writer drop 0x29ed880 (three calls), `_rjem_sdallocx`
through slot 0x64df4a0 (twice), the `_Unwind_Resume` PLT stub and `panic_in_cleanup` through slot 0x64df4c0.
Three source controls each lose the window.

Credit: Rust std drop glue (`dependency: rust-std`), attributed to `transport`, which owns the map type.
It is not first-party credit.

## Observations

- 0x2a03490 walks a SwissTable with 0x278-byte buckets. In each bucket it frees a byte buffer at +0x40,
  two 8-byte-element buffers at +0x58 and +0x78, and calls 0x29ed880 on +0xb0 and +0x160 unless the
  first word there is 0x8000000000000000. It frees nothing in the first 0x18 bytes.
- Its eight call sites are in four drops (0x24a9f30, 0x2a931a0, 0x2c820f0, 0x2dd79c0).
  0x24a9f30 first calls the Observer drop 0x24b4310, then this table drop, then the vtable drop of a boxed object.
- 0x29ed880 is registered as the drop of the rolling record writer
  ([RE-012 rejection task](../RE-012-node115-node-runtime-rejection-task/)).

## Inferences

- A bucket is a 0x18-byte key without drop glue followed by the 608-byte latency `Observer` of
  [RE-001-node115-driver-timing](../RE-001-node115-driver-timing/): name at +0x28, `recent` at +0x40,
  `samples` at +0x60, writers at +0x98 and +0x148, all shifted by 0x18.
- The order acquire, sites, compute in 0x24a9f30 is the field order of `Profile` in
  [src/net-utils/src/ip_semaphore/profile.rs](../../../src/net-utils/src/ip_semaphore/profile.rs), whose
  `Sites = HashMap<CodeLocation, Observer, BuildHasherDefault<DefaultHasher>>`. `CodeLocation`
  (file, line, column) is 0x18 bytes. The key type is otherwise not proved; any 0x18-byte key without drop
  glue gives the same body.

## Harness

[harness/](harness) is the probe of the RE-012 rejection-task packet (which compiles the matched writer drop
0x5a4d200 and its copies, including 0x29ed880) with one added module,
[node/src/sites.rs](harness/node/src/sites.rs): a `repr(C)` model of the 608-byte Observer that holds two
`Option<base::records::Writer>`, and an out-of-line function that drops two `Sites` maps. The node crate is
built with 7 codegen units; 3 gives the same body. The Observer fields other than the dropped ones are
layout stand-ins.

## Replay

```sh
cd research/work-items/RE-002-i11389-p12-profile-sites-drop
sha256sum -c MANIFEST.sha256
python3 verify.py             # committed body and every field against #115
python3 verify.py --build     # rebuild the harness (rustc 1.95.0, offline), require the same body
python3 verify.py --controls  # each source change in targets.json must lose the window
```

## Unknowns

- The real key type and the Observer fields that have no drop glue.
- The owners of the other three callers 0x2a931a0, 0x2c820f0 and 0x2dd79c0 (other Profile instances are likely).
