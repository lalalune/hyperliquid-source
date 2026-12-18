# RE-005 #3912 · Unvalidated EvmRawTx in both MessagePack writers

Component action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference d396f2bd6c. Can one Rust build reproduce the two writers
behind the tagged arms in RE-005-i3912-owned-raw-bole and
RE-005-i3912-tagged-arm-evm-raw-tx, including the 457-byte negative?

## Observations

Addresses are ELF VAs. Both calls pass the 11 bytes Unvalidated at
0x7db279. Each row compares one complete .text FDE to a distinct
unlinked Rust function. The two already registered callers are included
in the record to establish the precise source symbols and receive no
new credit. Both children are rmp-serde instances attributed to this
payload with the vendored-crates dependency.

| Writer | Caller and E8 | Child FDE | Child [start, end) | Raw | Fixed |
|---|---|---|---|---:|---:|
| Owned | 0x44b0c90 at 0x44b0d6f | 0x1292eac | 0x41a1c10..0x41a1dd9 | 418/457 | 413/413 |
| Borrowed | 0x44b0e30 at 0x44b0f01 | 0x1292d74 | 0x41a0cb0..0x41a0f19 | 575/617 | 569/569 |

The writers first check a ten-byte name against _ExtStruct. The extension
path passes the slice to 0x4592490, drops the temporary string and
references “expected tuple” at 0x7c65df. Unvalidated bypasses this path.
At +59 the bytes 41 80 7e 1a 00 74 52 or 41 80 7c 24 0a 00 74 52
test the respective readability flags before the +8 and +16 loads from
the payload. The nonzero paths call 0x4592490 then write_str. The zero
paths pass the low 32 bits of length to 0x41c5b90 or 0x41c5d30 and use
the full length for the copy. Comparisons at 0x41c5ba0 and 0x41c5bdf,
and 0x41c5d43 and 0x41c5dfe, split lengths at 256 and 65536. Both
helpers return c4 through 255, c5 through 65535 and c6 above.

## Reconstruction and controls

driver.rs is an independent MIT projection using the repository's
four-word EvmBytes model. Only the pointer and length are established
here. Other is a control variant. The owned and borrowed serializers
share a non-generic slice-to-text helper in the payload module. The
compiler keeps the loads on each side of the branch, resolving the
earlier 224 differing fixed bytes. The only change to published source
is an inline(always) hint on write_bin in a temporary copy of rmp 0.8.14.
These are build choices. The original types, codegen units, compiler
attributes and exact hex implementation remain unknown.

Two fresh builds agree on bodies.bin and comparison.json. On unmodified
rmp the two callers still agree, down to their relocation references,
but both children are 348 bytes with an outlined write_bin. The earlier
Vec<u8> stand-in used in the borrowed arm serialized a sequence. This
comparison instead supports the byte-string representation.

The new windows have 993/1074 raw equal bytes. Neither is wholly equal.
All 982 fixed bytes agree after excluding 23 four-byte PC32, PLT32 and
GOTPCREL operands with addend -4. The checker rejects each single-bit
flip at bit zero of a fixed byte, truncated bodies and wrong-case
literals. Substituting the sibling destination survives the caller mask
and fails the separate address check. The complete compiler names are
followed before removing ThinLTO suffixes. CIE, CFI and both 20-byte
LSDA sequences agree under the existing unwind comparator, which
resolves FDE pointers and checks the personality slot.

Seven more FDEs match in the same object graph. They are write_str
0x41c6610 and 0x41c6110, write_map_len 0x3d4f6d0, write_array_len
0x3d50270, Marker::to_u8 0x3d52310, finish_grow 0x43bd550 and reserve
0x43bd910. The checker resolves memcpy, allocator and error slots and
the unwind PLT entry. No vtable dispatch was observed. Helper and
caller comparisons add no windows.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3.12 with pyelftools.
Run at repository root. build.sh uses the existing locked offline
RE-010-i3912-action-serializers-rmp0814 harness, then rustc with
16 units, ThinLTO, opt-level 3, overflow checks and saved objects.
No captured binary or driver is run. offline.log retains compact build
identities and checker output. Use --write with the first --objects
command to regenerate the comparison files.

```sh
p=research/work-items/RE-005-i3912-evm-rmp-newtypes
for x in c d; do
    bash "$p/build.sh" work/evm24$x
    python3 -B "$p/check.py" --objects work/evm24$x
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Registration uses python3 -B "$p/check.py" --register then make catalogue.
Only the two children are new. comparison.json includes exact operand
bindings, raw helper bodies and target digests. The two length writers
compile to 413 and 980 bytes against 410 and 977. The prefixed encoder
is 171 against 387. No claim covers those helpers, their callees, final
link placement, runtime behavior or the component denominator. No gate
change. Next test whether co-locating the length writer with its caller
removes the extra return-register move while preserving the borrowed
writer's pointer argument.
