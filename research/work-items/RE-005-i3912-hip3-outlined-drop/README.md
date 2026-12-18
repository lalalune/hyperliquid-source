# RE-005 #3912 · Outlined Hip3DeployAction drop at 0x36dd220

Component action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference def114e978 and RE-005-i3912-action-u8. Can the second in-lane
copy withheld by RE-005-i3912-hip3-prices-drop be tied to its own caller
and the three calls with different destinations?

## Evidence

ELF virtual addresses. The 1,624-byte caller at 0x36db930 bounds its
relative table at 0x79bd44 to indices 0..89. At index 67 the value
at 0x36dbc97 advances the pointer by 8 and restores the frame. Its
E9 at 0x36dbca7 goes to 0x36dd220. This is the Hip3DeployAction slot
in the compiled Action cleanup tables checked by the companion
RE-005-i3912-hip3-star-drop packet. The caller uses an outlined drop.
This is an inference about the caller from that slot and the callee
comparison. The complete caller has no identity claim here.

FDE 0x11f4460 covers [0x36dd220, 0x36ddce1). The 17 signed offsets
at 0x79bf20 agree with the object. The earlier body at 0x3b62c50
uses another table. Three other operands change destinations.

| Operand | Earlier | Here | Object and target bytes | Fixed differences |
|---|---|---|---:|---:|
| +1462 | 0x3b63e90 | 0x36ded40 | 190 | 0 |
| +2626 | 0x3b618a0 | 0x36d9dd0 | 86 | 0 |
| +2735 | 0x3b614f0 | 0x36d7eb0 | 110 | 0 |

The first is Hip3StarProxyOperation with optional CancelAll.assets.
The other two clean up the wrapped price maps. The earlier probe
without the option produced a different proxy extent. The new
comparison checks each source helper against its specific destination
and checks the old and new callees with the RE-010 reuse audit.

## Implementation and comparison

Two builds using the proxy configuration reproduce comparison.json
and bodies.bin. The emitted parent bytes also equal the object bytes
of the prices packet. One additional distinct FDE using that same
body, no new unique source body or helper credit. Raw 2,537/2,753,
fixed 2,517/2,517 after masking only four-byte object fields with
addend -4. CIE, CFI and 116 LSDA bytes agree. One PC32 table,
35 GOTPCREL calls to sdallocx and panic_in_cleanup and 23 PLT32
edges including three unwind resumes. No vtable identified.

Of 20 other call sites, 11 match outside helper relocations. Five
differ in fixed bytes and four differ in length. All gaps and hashes
are retained. The replay rejects reversed dispatch entries, truncation
and fixed-byte mutations. A changed relocation byte survives the
masked comparison. The other copies at 0x21d9490 and 0x57aae40
remain outside this lane. No gate change. Next resolve the 1,624-byte
caller and the tree helper at 0x390b5b0.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
Run the companion packet's two offline builds from repository root
or reuse their saved objects. The proxy build uses ThinLTO, 16 codegen
units, opt-level 3, overflow checks and import limit 200. Static only.

```sh
p=research/work-items/RE-005-i3912-hip3-outlined-drop
python3 -B "$p/check.py" --build work/star71
python3 -B "$p/check.py" --build work/star71b
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Add --write on the first comparison to regenerate, then use --register
and make catalogue for a tree without this window.
