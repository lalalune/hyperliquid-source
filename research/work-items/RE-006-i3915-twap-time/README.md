# RE-006 #3915 • upper TwapState writers and Time newtype

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, base 7e579f4337 plus the [TWAP placements](../RE-006-i3915-twap-link/README.md).
This adds the two state writers that call the upper spec, E and S fields.

## Reproduce

From the repository root on Linux x86-64, with the pinned Rust toolchain,
Capstone and pyelftools. Only source builds and static comparisons run.

```sh
d=research/work-items/RE-006-i3915-twap-time
python3 "$d/compare.py" >work/twap-time.log
diff -u "$d/offline.log" work/twap-time.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The default compiles twice in fresh directories under work/. The
`--objects work/stateA work/stateB` option replays two saved build trees.
Use `--write` to regenerate windows.json, bodies.bin and unplaced.bin and
invoke the existing orderbook FDE registrar, then run make catalogue.
Build commands are in compile_writer. Rust 1.95.0, release, opt-level 3,
ThinLTO, overflow checks, 16 CGUs, save-temps, metadata twap.
The [MIT harness](../RE-006-node115-orderbook-twap-writers/harness/src/twap.rs)
and offline lock are reused in a temporary copy. The itoa relative path is
resolved to the same vendor tree. No dependency source is modified.

## Observations

| State writer FDE | Two caller sites | Time call | Unplaced equal |
| --- | --- | --- | --- |
| 0x5a0bcd0..0x5a0c009 | 0x53127b8, 0x5317ef8 | +0x169 to 0x52f9680 | 757/825 |
| 0x5a0c010..0x5a0c256 | 0x5279990, 0x52af000 | +0x171 to 0x52fd6d0 | 510/582 |

Both read the field address at base +0x48 into r8. The name argument
is four bytes at 0x459f78, ASCII Time. Callers 0x549b950+0xad and
0x549b410+0xab independently give the same pointer, length and respective
call targets. Both 172-byte callees contain the split _ExtStruct test.
The spec precedes slices, Time and executed quantity. At +0x1c4 and
+0x1d9 each writer calls the E and S field bodies. The object section
hash identifies each field except the two borrowed E/S writers which
also require the key literal. Both outer callers for each specialization
point to one physical body. Each is counted once.

## Reconstruction and controls

The original derived Time in the earlier named harness yielded 833/590
bytes here. The call to format the inner value was inlined through the
newtype boundary. [time.rs](time.rs) keeps the newtype call out of line.
A second generic serialization client accepts a variable name to retain
the observed name argument. With only the constant client the two
writers shrank to 813/570 and omitted the name. The auxiliary client
models a compilation boundary. Its presence in the node is unknown.

Two builds agree on complete STT_FUNC bytes, field identities, relocation
records and object unwind bytes. [windows.json](windows.json) retains
raw differences, symbols, extents, placement and frame data. [offline.log](offline.log)
records caller checks, external bindings and hex offset/type/destination
triples. PC32 derives from actual object strings, PLT32 from compiled
field identities and outside callers, GOTPCREL from the outside hex call
and dynamic slot. Addresses use inspected #115 layout. Only the 37 real
four-byte RELAs with addend -4 are placed. No final masks. Both placed
bodies match, 1,407/1,407 bytes. Two complete 76-byte FDEs match after
placing their CIE distances and PCs. Shared CIE already compared, no LSDA.
51 rejected controls cover individual displacement flips, body flips,
short bodies, dropped records and four frame corruptions per FDE.

The write_time specializations compile to **189 bytes against 172**.
Their destinations and calling convention are supported, their bodies
remain unmatched. The underlying date representation, all transitive
helpers, dispatch and original build graph remain open. No gate change.
Next isolate the two newtype helpers and compare the extension branches
and formatting calls independently.
