# RE-005 #3912 · NetChildVaultPositions in the owned MessagePack writer

Component `action-wire`. Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 6fd3fbc9c1 and RE-005-i3912-owned-raw-bole for the original
set control. Can the owned serializer pass the collection wrapper name
explicitly while retaining the two collection fields? Static analysis only.

## Observations

ELF VAs, exclusive ends. At 0x36b59a8 in 0x36b3f80 the dispatcher
advances the payload by eight and passes Action, NetChildVaultPositions,
type and NetChildVaultPositionsAction. The call at 0x36b5a0d reaches
0x46d8280..0x46d84d4 in .text (FDE 0xef6284). The previously measured
borrowed arm at 0x46d80d0 is distinct and excluded. census.json retains
the dispatch bytes, addresses, CIE and FDE programs, masks, differing
offsets, bindings and helper measurements.

At 0x46d8298 the flag at writer +0x1b selects map (1 gives 0x83) or
array (0 gives 0x93). The first field key comes from childVaultAddresses
at 0x7da829. The call at 0x46d8367 passes payload +0 to 0x4161ca0.
At 0x46d8376 the payload advances by 24 bytes. The key assets is stored
inline. At 0x46d83c3 the code loads 0x7d39d4 (UnvalidatedCollection)
and passes length 21 and the second field to 0x419d250 at 0x46d83d8.

Both callees test the first field word before using the third word as
a count at 0x4161cd1 and 0x419d2a2 respectively. Their loops call
0x37c5980 and 0x37c7d20. These reads support retaining the existing
BTreeSet hypothesis. Exact container and iterator identity remain open.

## Implementation and comparison

The MIT values.rs wrapper serializes the ordered set by declaring its
sequence length and writing each element. build.sh changes just the
inner asset set in a private copy of the owned-send source and uses the
same owned-gov driver. The wrapper, inline choice and compiler partition
are hypotheses. With the original set at 18 codegen units the arm is
580 bytes and the rebuilt call omits the explicit wrapper name. With
the new source at 15 units the arm is 541 bytes. Neither is credited.

Two independent 18-unit builds with ThinLTO and overflow checks give
identical records and unlinked bodies. One registered arm, zero raw-equal,
one relocation-qualified, zero unmatched. 552/596 bytes agree raw,
552/552 outside 11 PC32 or PLT32 four-byte operands with addend -4.
The linked arm also qualifies. Each non-relocation byte flip and a short
body fail. Changing any displacement passes the masked comparison but
fails destination equality. The verifier checks both literal addresses
and linked helper bindings. CIE and CFI agree except for excluded FDE
distance and initial PC. No LSDA or indirect call in the arm.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, GNU nm 2.42, Cargo and rustc 1.95.0. Use fresh paths or reuse the
two verified dependency builds from each adjacent packet. No target
or probe execution.

```sh
g=research/work-items/RE-005-i3912-owned-gov
s=research/work-items/RE-005-i3912-owned-send
b=research/work-items/RE-005-i3912-owned-raw-bole
p=research/work-items/RE-005-i3912-owned-child-vault
for i in a b; do
    bash "$g/build.sh" work/gov9$i
    bash "$s/build.sh" work/send9$i work/gov9$i
    bash "$b/build.sh" work/more9$i work/send9$i work/gov9$i
    bash "$p/build.sh" work/fnet9$i work/gov9$i work/send9$i
done
python3 -B "$p/census.py" --builds work/fnet9a work/more9a work/fnet9b work/more9b
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write with the two-build command to regenerate census.json and
bodies.bin. Register with `python3 -B "$p/register.py"` then
`make catalogue`. offline.log contains build and check output.

## Remaining gaps

write_str (0x41c6610, 532 bytes) and reserve (0x43bd910, 142 bytes)
match outside their own relocations, with equal CFI. The collection
helpers differ in extent. 0x4161ca0 has 692 target versus 1174 compiled
bytes. 0x419d250 has 658 versus 937. Both have LSDA pointers recorded
without an equivalence claim. No helper credit. Transitive destinations,
placement, full behavior and component identity remain open. Next test
whether separating the iterator advancement into another codegen unit
reproduces the two outlined calls.
