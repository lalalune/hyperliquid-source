# RE-001 #3906 · Mempool address map cleanup

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 6e9fe88e9147c3c0e50693ec1a0b26f1543f1131.
Can the same Rust row type explain the three map visitors and their
cleanup on failed deserialization? Static comparisons only.

## Evidence

These are complete half-open .eh_frame ranges in ELF virtual addresses.
The [foundation allocation](../RE-001-node115-foundation-owner-evidence/functions.tsv)
classifies them as duplicate-key map readers. Each dispatch site is a direct call.

| Access | Dispatcher / call | Extent | Raw equal | Equal outside fields |
|---|---|---|---:|---:|
| MessagePack map | 0x1b33860 / 0x1b33995 | 0x27cb670..0x27cba8e | 979/1054 | 978/978 |
| Copied bytes | 0x1b33860 / 0x1b33d58 | 0x27d8150..0x27d8490 | 753/832 | 752/752 |
| JSON array | 0x2d83c40 / 0x2d83d31 | 0x2810790..0x2810a0e | 578/638 | 574/574 |

The MessagePack parent at 0x1bd6460 calls its dispatcher at 0x1bd6c05
and 0x1bd6e5d. The JSON parent at 0x1e848c0 calls its dispatcher at
0x1e84c64 and 0x1e84d4f. The instruction at 0x1e853c9 loads vtable
0x6424c50 whose expecting method references `struct Mempool`. The strings
at 0x5c92c5 and 0x5d292f run together as `address_to_txs`, `len` and
`struct Mempool with 2 elements`.

The compares at 0x27cb68a and 0x27d8176 limit initial capacity to
0x5555 rows, floor(1 MiB / 48). All three reach 0x2daa670 and reference
`duplicate key` at 0x5f7454. The byte path walks initialized rows at
0x27d83b0 with stride 48, passing the row base to 0x2303430 at 0x27d83bd.
That function reads the vector at +24, visits elements from data +16
in steps of 352 and calls 0x23001a0. Cleanup at 0x277a460 has the
same body outside relocations. The vector drop at 0x277b0b0 and the
builder both call 0x2303430.

## Implementation and comparison

[The probe](src/lib.rs) instantiates the [SmallMap visitor](../RE-001-node115-foundation-smallmap-content-wave5/small_map/src/de.rs)
with an Address and a vector of (Time, TransactionSigned) pairs from
[the EVM decoder](../RE-008-alt-state-type-decoders/harness/evm/l/src/node.rs).
The 48 and 352 byte strides are compile-time assertions. A separate
transaction vector instantiation exercises the same drop type. The
concrete types are layout hypotheses. In particular the decoder leaves
the cached hash unset. No actual transaction is processed.

Two independent builds yield the same three STT_FUNC bodies and census.
Zero are raw-identical, three qualify outside relocations and zero remain
unmatched in this selection. Of 2,524 bytes, 2,310 agree raw and 2,304/2,304
agree outside 55 four-byte PC32, PLT32 or GOTPCREL fields with addend -4.
[compare.py](compare.py) pins every destination, GOT pointees, count
overflow Location and the unwind PLT and JUMP_SLOT. The FDE instruction
streams and 212 LSDA bytes agree. An opcode change fails byte comparison.
Redirecting growth passes the mask and fails the destination check.

[offline.log](offline.log) records the called-symbol checks for the key,
value, byte tuple and JSON tuple readers and the three cleanup addresses.
They match outside their own relocations including census operand checks.
The two 195-byte drops share one compiled body. No helper, twin or
out-of-range comparison earns a window here. The called builder is
874 bytes against 543 at 0x2daa670.

The six-unit [control](control.py) gives the same three lengths but
8, 315 and 8 unmasked differences respectively. It adds 24 to rdi
before walking the rows, passing the value field instead of the pair.
The ten-unit build passes the row base in agreement with the target.
This distinguishes compiler output without identifying the original
partition settings.

## Reproduce

From the repository root on Linux x86-64 with binutils, pyelftools and
the locked dependencies available offline. Rust 1.95.0, opt-level 3,
overflow checks and ThinLTO. The harness uses ten codegen units,
alt_evm_decode one and the default profile sixteen. Neither the probe
nor the captured target runs.

```sh
p=research/work-items/RE-001-node115-mempool-map-27cb670
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
for a in 27d83b0 2303430 277a460 1e853c9 2daa670; do
  objdump -d -M intel --start-address=0x$a --stop-address=$((0x$a+192)) artifacts/node/115/hl-node
done
```

To regenerate, use `python3 "$p/compare.py" "$deps" --write` with the
first build's release/deps directory. Register via the census command
with --register, then make catalogue and python3 tools/byte_window_overlaps.py.
No gate requested. The builder, deeper callees, dynamic resolution,
CIE/personality, vtable contents and full wire schema remain open.
Next compare the builder's sort and duplicate-key cleanup paths separately.
