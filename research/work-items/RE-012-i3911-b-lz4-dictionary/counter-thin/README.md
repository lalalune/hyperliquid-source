# RE-012 #3911 TCP writer match counter in both drivers' object

Transport, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference revision `8c7deb609e276ac2a0295c3fcdd4b3a398ba9dd1`.
Static dependency comparison only.

## Reproduce

From repository root use the archive and Python staging commands in
[compressor-placement](../compressor-placement/README.md). Same official
lz4_flex 0.11.6 archive, license, features, probe and host tools. The replay
reruns that comparison under work/lzproof. It adds no_mangle to the three
probe exports in temporary storage to retain them in a cdylib. No library
or captured executable is run. See compare.py for complete rustc 1.95.0
arguments including embedded bitcode, checked overflow, opt-level 3, probe
16 CGUs and ThinLTO with saved temporary objects.

```sh
p=research/work-items/RE-012-i3911-b-lz4-dictionary/counter-thin
PYTHONPATH=work/lzproof/py python3 -B "$p/compare.py" >work/lzproof/counter.log
cmp "$p/offline.log" work/lzproof/counter.log
```

## Evidence

Change types: non-ui

Proof of change: the [prior rlib](../compressor-unwind/README.md) gave
279 bytes for count_same_bytes. ThinLTO with 16 dependency CGUs gives
312. Changing only the dependency CGU count to one gives 385, including
the scalar remainder and five cold failure edges. Two clean builds give
the same complete object. ELF VA 0x477e7c0..0x477e941 (exclusive) comes
from the actual FDE range. Both drivers call that section directly at
0x477ebb5 and 0x477f2b5 (E8, PLT32). The compiler emits five PC32
location fields for block/compress.rs and five GOTPCREL references to
slice_index_fail and panic_const_add_overflow. Apply S-4-P using the
prior conditional placement and unique location coordinates.

Test results: 385/385 after placement, formerly 365/385 raw in
node115-w2-thinlto-477e7c0. In the very same object the sink, both drivers
and last literals still match all 4,202 bytes. Across five FDEs 141 fields,
zero masks, all 4,587 individual byte flips and each field destination
increment rejected. All coordinates are ELF VAs.

Runtime logs: [offline.log](offline.log) includes exact input and output
hashes, counter bytes before and after placement, relocation field VAs,
caller checks, FDEs and controls. The four other ranges and placement
rules are recorded in the linked placement packet.

## Limitations

Controller proposal: upgrade existing node115-w2-thinlto-477e7c0 with
the placed hex in offline.log, retaining foundation / vendored-crates.
No new denominator, private profile inference, first-party credit or gate.
The caller poll extents and panic bodies remain open. Next verify the
counter's own unwind and location data against this ThinLTO build.
