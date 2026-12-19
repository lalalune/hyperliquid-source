# RE-001 #3906 · Settlement key insertion at 0x3900910

Foundation, rust-alloc dependency. Static Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9a8b13e0d1. Can the [settlement ordering model](../RE-005-i3912-settlement-iterator/)
reproduce the insertion reached by sequence decoders and bind all
three of its calls independently of the twin at 0x243cdd0?

## Reproduce

From the root use two fresh directories under work/. [build.sh](build.sh)
compiles [lib.rs](lib.rs) directly with the Rust 1.95.0 sysroot and the
existing compile-only allocator shim. Eight codegen units, optimized
ThinLTO, overflow checks and v0 symbols. The driver takes the function
address and uses true as linker. No application or captured code runs.
[offline.log](offline.log) has tool versions, input hashes and replay.

```sh
p=research/work-items/RE-001-settlement-insert-3900910
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" settlement-a
bash "$p/build.sh" settlement-b
python3 -B "$p/census.py" work/settlement-a work/settlement-b
for pair in '3900910 3900af3' '243cdd0 243cfb3' '35c1e70 35c1fed' '38fb690 38fb717' '370c840 370c9da' '2fcf2d0 2fcf42f' '3969fe0 396a29f'; do
  set -- $pair
  objdump -dw -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use `--write` on the census command to regenerate comparisons. Initial
registration uses `python3 -B "$p/register.py"` and `make catalogue`.

## Observations

Calls at 0x2fcf38a, 0x30a2621, 0x396a104, 0x396a8c8 and 0x3fc933a
reach this FDE. The first is inside the [set sequence visitor](../RE-010-alt-action-deserializers/).
The loop reads count at node +1682, starts keys at +8 and advances by
152. A greater key continues scanning. A lesser key or end of scan
descends through the edge array at +1688 if height permits.

0x3900971 calls 0x35c1e70, which compares unsigned words at key +144
then up to six byte strings using memcmp. On equality 0x39009ac drops
the incoming key via 0x38fb690, whose six conditional frees use 24-byte
strides. AL is set to one. For a vacant position the code moves the
key into a stack entry, calls 0x370c840 at 0x3900ad1 and clears EAX.
This is consistent with BTreeMap insertion returning an optional unit
under a set. The model orders a word, two strings, a pair of strings
and a final string array. Private field names and types remain inferred.

## Results and controls

| Role | Full ELF extent, exclusive end | FDE | Raw equal | Equal outside RELA |
|---|---|---|---:|---:|
| Insert | 0x3900910..0x3900af3 | 0xe37710 | 471/483 | 471/471 |
| Order | 0x35c1e70..0x35c1fed | 0xdde204 | 357/381 | 357/357 |
| Drop | 0x38fb690..0x38fb717 | 0xe36fa0 | 111/135 | 111/111 |
| Vacant entry | 0x370c840..0x370c9da | 0x11ff6d8 | 354/410 | 354/354 |

Both builds reproduce all four complete STT_FUNC comparisons with
`-Cllvm-args=-import-instr-limit=350`. With the default import limit the
insertion contains the same 483 unlinked bytes followed by 19 more,
including drop and unwind resume calls. This fails the complete extent
check. The flag is a reconstruction choice. Original compiler options
remain unknown. [bodies.bin](bodies.bin) retains the unlinked insertion.
[census.json](census.json) retains both arms, helper pairs, caller bytes,
field bindings and unwind records.

The root excludes only three PLT32 fields at +0x62, +0x9d and +0x1c2,
each four bytes with addend -4. Replay checks their symbols, decoded
destinations and definitions, following the local drop reference in
the caller's object. It checks CFI, the vacant-entry LSDA, GOT slots,
dynamic imports and the capacity assertion and Location. Shifted,
truncated, extended and single-bit mutations at each byte of the root
are rejected. The [known twin](../RE-001-node115-residual-twin-classes/)
agrees outside those fields but calls 0x1d69e10, 0x2438e70 and 0x26d6250.
No credit for the twin or already registered helpers.

Only 0x3900910 enters the registry. Transitive insertion and cleanup
edges beyond the immediate callees, other data, vtables, allocator
identity, CIE placement, runtime and whole-ELF identity remain open.
No first-party or gate change.
