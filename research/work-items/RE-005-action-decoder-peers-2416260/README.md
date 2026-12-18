# RE-005 #3912 · Alternative Action decoder callers at 0x2416260

Component action-wire. Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF VAs, decimal field offsets. Base f26232e235 with the decoder
links, unwind, cleanup and Expected comparisons. No captured code ran.

## Evidence

All placements here are diagnostic predictions using the #115 ELF.
The [compiler comparison](../RE-005-i3912-action-compiler-windows/)
keeps the untouched Rust output and original relocation masks for
credit. This packet changes no registry entries or gates.

Can other callers identify the remaining direct calls and GOT slots
even when a compiler section occurs in several objects?
[peers.py](peers.py) starts with the 104 first-party bodies from
[decoder links](../RE-005-action-decoder-links-186c130/). Search the
1,435 non-reused RE-010 records in the lane, including those outside
the action-wire shard. Use the entire compiled body, every relocation
and the RE-010 referents to identify each matching occurrence.

For each build of each executable independently, group references by
relocation kind and full symbol with hash. Local symbols also require
the same object. [objects.json](objects.json) groups identical site sets
for storage. Each key gives units, executable, local object or empty
string, kind and symbol. Each site gives VA and displacement offset.
The 269 groups involve 1,243 distinct FDEs. Recheck all their extents,
fixed bytes and available literal, table and slice comparisons against
the authenticated ELF.

## Implementation and comparison

Union the corresponding sites for each field across all groups.
Exclude the entire subject, any caller sharing its short Rust name and
any caller sharing its unlinked body hash. Require two distinct remaining
body hashes and a single observed destination from all remaining sites.
Check that no peer operand touches the subject. Direct destinations must
start an FDE or lie in the PLT. GOT destinations must be aligned slots.
Of 312 residual PLT32 and GOTPCREL fields with addend -4, 100 lacked
witnesses, 68 had disagreement and 144 had predictions. Place the 140
successful predictions as signed PC-relative displacements from the
end of each field into the previously compiled sections. Flip byte zero
and each placed field separately. All 171 changes fail comparison.

For [Abstraction](../RE-005-action-json-tags-2416260/) 0x2416260–0x241652e, 14 peer sites predict the
same unit_variant at 0x1e3e7c0 for +255, +337, +359, +381 and +403.
Overflow checks use slots 0x64df520 and 0x64df848. The unwind tail
uses 0x63f0a50 and slot 0x64df4c0. The 10 fields bring equality to
687/718. The same unit_variant prediction holds at 0x241c5b0,
0x241ddb0 and 0x25d7ab0. In the UnvalidatedTemplateInstance drop
0x18a6ff0–0x18a70bd, the two Drop callees at 0x2471fd0 and 0x2500c80,
five allocator slots and two resume calls account for all nine fields.
See [unwind](../RE-005-action-decoder-unwind-18a3bd0/) for the two
compiler alternatives with different frame padding.

[comparison.json](comparison.json) records four wrong predictions.
At 0x1873b30 +87 and 0x1873cb0 +80 the Unvalidated decoder goes to
0x25d5180 instead of 0x25d53e0. The SetBole drop at 0x18a3bd0 +433
goes to 0x18a2050 instead of 0x21d8ab0. The error drop at 0x25d7ab0
+759 goes to 0x25f9cc0 instead of 0x2437610. All four stay masked.

## Results and limitations

31 existing FDEs improve from 11,205 to 11,732 equal bytes of 11,997.
65 direct fields and 75 slots placed. Eleven raw after placement, 20
qualified with 76 masks. The 159-byte Result drops at 0x1d95240 and
0x1d9c140 share their unplaced bytes. Count 30 distinct prior hashes
and 31 placed. No new extent, dependency or gate credit. These are
conditional predictions. Neither slot contents nor callee bodies,
data layout or whole ELF identity follow from a call displacement.
Next compare the two error drops at 0x25f9cc0 and 0x2437610.

## Reproduce

Use the locked RE-010 Rust builds from the decoder links packet on
Linux x86-64, rustc 1.95.0, ThinLTO, opt-level 3, overflow checks and
save-temps. [offline.log](offline.log) records both object passes.

~~~sh
p=research/work-items/RE-005-action-decoder-peers-2416260
for dir in work/dec13 work/check14; do
  python3 -B "$p/peers.py" --objects "$dir"/{24,16,5,4,3}
done
python3 -B "$p/peers.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~
