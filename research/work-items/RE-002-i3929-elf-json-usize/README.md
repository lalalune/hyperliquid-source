# RE-002 #3929 · Which integer is read through 0x63fc8a8 and 0x63fedf0?

RR04 ELF, foundation allocation, vendored-crates dependency. Linux x86-64
node #115 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 65a2d41c78. ELF virtual addresses, exclusive ends.
Static inspection only. The executable and probe are never run.

## Evidence

The unique matching FDE [0x1574a60,0x1574d64) receives a 48-byte
StrRead copied from the first argument. A displacement scan followed
by decoding from FDE starts finds one direct call at 0x1501d8a in
[0x1501b80,0x1501f36). That caller populates a slice, zeroes two
words and repeats the slice before passing the stack address.

Both serde_json 1.0.152 from_trait instances, usize and u64, give
the same 692 bytes outside 20 relocation fields. Their field offsets
and kinds also agree. The target determines the choice through five
PC32 operands. Three point to 0x63fedf0, two to 0x63fc8a8. These are
separate 32-byte Expected tables, with the only RELATIVE at +24.
Both slots point to the 25-byte formatter at 0x1529cc0 for "usize".
The probe's corresponding tables also share one formatter. The u64
control fails all five diagnostic checks. This distinguishes two
otherwise interchangeable x86-64 candidates. The generic name follows
from the compiler symbols and the two table comparisons.

| Reference | Target | Probe comparison |
|---|---|---|
| GOT 0x64e0900 | 0x5c54bd0 | invalid_type, 94 B |
| GOT 0x64e0910 | 0x5c54c30 | invalid_value, 94 B |
| GOT 0x64df520 | 0x1681da0 | addition overflow panic, 25 B |
| GOT 0x64df4a0 | 0x635de30 | sdallocx, target 165 B vs probe 152 B |
| Location 0x63ff260 | 0x4365e0 | read.rs 570:9, all 24 B and path |
| Direct calls | 0x1575d40, 0x15763b0, 0x159ce10 | parse_integer 391 B, peek_invalid_type 775 B, fix_position 85 B |
| Direct calls | 0x1575390 | peek_error, target 102 B vs probe 207 B |
| PLT 0x63f0a50 | _Unwind_Resume | symbol checked through JUMP_SLOT |

The four GOT slots have zero file values and RELATIVE records in
both images. The two vtables and the Location have zero pointer fields,
matching non-pointer bytes, source R_X86_64_64 records and linked
RELATIVE entries. These data are already covered by the
[map and array](../RE-002-i3929-elf-map-array-relro/) and
[JSON Location](../RE-002-i3929-elf-json-locations/) packets.
Only the 772-byte reader is registered. No twin, helper or data credit.

## Reproduce

From the root, Python 3.12.3, NumPy 2.3.5, Capstone 5.0.7,
rustc 1.95.0. [build.sh](build.sh) uses the locked
[JSON router harness](../RE-011-i3922-evm-rpc-json-from-str/) with
a new probe, opt-level 3, ThinLTO, 16 codegen units, overflow checks,
v0 symbols, retained link relocations and the observed serde_json
source prefix. The remap accounts for the path spelling and length.
The compile uses tikv-jemallocator 0.6.0. A preliminary system allocator
trial in the [Location harness](../RE-002-i3929-elf-json-locations/)
produced a 752-byte body with different deallocation sequences.
It is excluded from the registered comparison.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-json-usize
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3922-evm-rpc-json-from-str/Cargo.toml
for d in i85usizeC i85usizeD; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/check.py" "work/$d" >"work/$d.check"
  cmp "$p/offline.log" "work/$d.check"
done
cmp work/i85usizeC/out/release/evm_rpc_json work/i85usizeD/out/release/evm_rpc_json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Both clean builds agree. The [checker](check.py) adapts the Duration
comparison and uses the shard-aware registry helper with `--register`.
[reader.bin](reader.bin) is the unmodified linked compiler extent.
[reader.json](reader.json) retains all source fields, observed
destinations and raw differences. 705/772 bytes agree raw and 692/692
outside the 20 four-byte PC32, PLT32 and GOTPCREL operands. Applying
the observed destinations gives 772/772. The checker rejects truncation,
each single-byte target change and shifting each destination by one.
[offline.log](offline.log) shows the matching frame result through the
successful assertions, the compiler symbols and the helper comparisons.
Equal-size helpers agree outside their own recorded fields with equal
frames. Their transitive destinations are open. The allocator and
peek_error extent differences prevent full closure. No gate change.
Next resolve the caller's input and return-value use at 0x1501b80.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. The stored linked body differs from the first one
only in relocation fields. All other object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.
