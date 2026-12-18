# RE-005 #3912 · VoteGlobalAction l at 0x511b3a0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 4e024ea5ff. Action-wire caller, one foundation window under
vendored-crates, like the [x wrapper](../RE-005-vote-x-511f170/).
No additional collector, parent, first-party or gate credit.

## Evidence

In the 11,776-byte VoteGlobalAction FDE at ELF VA 0x53bf840, the arm at
0x53c12e9 advances the payload by eight. It loads VoteGlobalAction and
the one-byte key l, loads index 10 into ECX at 0x53c1310 and calls
0x511b3a0 at 0x53c1315. The [replay](census.py) verifies both compiled
parent candidates, their literals and switch, and follows this exact
object call. One candidate supplies a 563-byte wrapper. The other
selects the only matching 868-byte body in each clean build.

The [object](bodies.bin) matches the complete .text FDE
[0x511b3a0, 0x511b704) in 796 of 868 positions raw and all 788 positions
outside relocations. The linked extent, CIE and CFI agree. Neither side
has an LSDA. One relocation-qualified window and zero raw-equal windows.

The [record](census.json) gives the 20 four-byte fields with addend -4.
Two key writes target 0x510d230, escaping targets 0x50a3510, eight reserves
target 0x5963a10. All eleven compiled callees match outside their own
relocations. Four GOT references resolve to memcpy and three panic paths.
The Rust panic bodies also qualify. The other PC-relative data references
select the unreachable message and three serde_json locations with matching
line and column. Source path prefixes differ. No vtable dispatch was found.

At +344 the PLT32 field selects collect_seq at 0x5035b50. The local
collector is 1,397 bytes and lacks the three outlined iterator calls.
The [asset sequence object](../RE-005-i3912-asset-sequence/) independently
matches this 1,378-byte collector outside its 24 relocations. The verifier
checks all 24 destinations. At +215, +388 and +1210 the target calls
0x513b420. At +601 and +1144 it calls 0x50fbec0. The previously linked
471-byte B-tree iterator and 321-byte digit writer match those bodies
raw. The new build independently matches that digit writer as itoa u32.
This supports a set of unsigned 32-bit values. Its domain remains unknown.

## Implementation and controls

The [build](build.sh) reuses the earlier x experiment with wrapped l
and x. The l field is UnvalidatedCollection over BTreeSet of u32.
The [log](offline.log) records two clean target directories with
identical inputs, both producing the same object and operands.
Moving the same wrapped source to vx71b gives 1,526 and 2,242 bytes,
as does the bare control at vx71c. The integrated match depends on
build context, so these controls alone cannot determine the source
type. The replay rejects both off-by-one lengths and a bit flip at
each byte, checking displacement destinations for masked bytes.

## Reproduce

From repository root with fresh paths, Linux x86-64, rustc 1.95.0,
LLVM 22.1.2, GNU nm 2.42, Python 3.12.3. Locked offline RE-010 harness,
checked overflow, ThinLTO, 13 dependency and three final units. Cargo
path hashes can change unit placement. No captured or linked ELF runs.

```sh
p=research/work-items/RE-005-vote-l-511b3a0
bash "$p/build.sh"
python3 -B "$p/census.py" work/vx71{,repeat,b,c} > work/vx71/replay
diff -u "$p/offline.log" work/vx71/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use --write and --register with the census command to refresh evidence
and the owning shard, then run make catalogue. Deeper helper relocations,
the external memcpy implementation and final layout remain open.
Next compare vote r and its 2,030-byte collector at 0x502db90.
