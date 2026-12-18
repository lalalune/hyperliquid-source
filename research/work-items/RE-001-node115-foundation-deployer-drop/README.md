# RE-001 #3906 · Deployer cleanup in two map readers

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Do the pending-value and full-row destructors differ by the
placement of the same string and map?

## Observations

The JSON reader at 0x3738f60 calls the pending-value cleanup at
0x373921b and the full-row cleanup at 0x373916d and 0x373923c.
The MessagePack reader at 0x373f550 uses 0x373fa38 for the value
and 0x373f9dd and 0x373fa5c for the row. The caller evidence in
RE-001-node115-foundation-json-stake-rows identifies OutcomeDeployer,
the five value fields and the 104-byte row stride. That build's drops
span only 136 and 137 bytes.

The first capacity load uses +0 in [0x36e0260, 0x36e033e) and
+24 in [0x3d86960, 0x3d86a3f). The next capacity or map tag
sits 24 bytes later in each. Both call 0x4590c70 for the ring,
0x393fa50 for the tree iterator and shift by five to release
32-byte inner rows on both normal and exceptional paths. All
three deallocator references in each function use the slot at
0x64df4a0, RELATIVE to 0x635de30. The unwind edge targets the
_Unwind_Resume stub at 0x63f0a50.

## Inference and comparison

[src/main.rs](src/main.rs) models the key as 20 bytes, the value
as a string, a small-map or tree representation and three opaque
words. Its inner map uses a byte and a tree set of addresses.
Keeping both drops and the consuming iterator reachable with
LLVM inline threshold 300 yields 200/222 and 200/223 raw, or
198/198 and 199/199 outside six four-byte fields per function.
This threshold is a probe choice. The address wrapper, byte
discriminants and remaining words are layout assumptions.

Two independent build directories reproduce the same body hashes,
bindings and LSDA in [offline.log](offline.log) and [census.json](census.json).
The verifier compares CIE and FDE instructions outside the personality
and address references and checks both 16-byte LSDA tables. It
rejects a one-byte shift, a flipped opcode and a bit change in each
displacement. The last control passes the masked comparison alone.
The nested destructors, allocator, data and final link remain outside
this claim. No gate is changed.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. From the repository root use
fresh output paths. The builds use the offline lockfile, ThinLTO,
16 codegen units, overflow checks and v0 names. Static only.

```sh
p=research/work-items/RE-001-node115-foundation-deployer-drop
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/drow28-$i"; done
python3 -B "$p/compare.py" work/drow28-{1,2} >work/drow-repeat28.log
cmp "$p/offline.log" work/drow-repeat28.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Registration uses census.py
--register followed by make catalogue.
