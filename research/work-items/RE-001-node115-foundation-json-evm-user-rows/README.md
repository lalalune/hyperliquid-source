# RE-001 #3906 · JSON EVM user map rows

Foundation. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ec97d88cb2. Which value path distinguishes this 56-byte
L1Map row from the publisher report layout?

## Evidence

The complete .eh_frame FDE is [0x3758b60, 0x3758e57) in ELF VAs.
The Exchange reader at 0x3efb050 calls 0x3c75790 at 0x3efcfd7.
This calls the map visitor at 0x3c759d6 and sequence visitor 0x3773a20
at 0x3c75881. Both paths reach the same struct reader 0x3fdede0,
through 0x3f4a880 and 0x3f4f0b0 respectively. Both use collector
0x3cbf7f0. The map path multiplies the index by 56 at +0x55 and
the growth helper 0x43bbe90 sets r9d to 56 at +0x2c. The value
reader's duplicate-field arms load the strings T, b, g and t at
0x3fdf6b1..0x3fdf6cc with a shared length of one at 0x3fdf6d8.

## Implementation and comparison

The MIT probe uses the RE-008-alt-oracle-hip3-template map, User and
Time with the field layout modeled in RE-002-node115-elf-json-struct-readers
at_3fdede0. EvmUserState and the meaning of the fields remain inferences.
The key, value helper and custom error comparisons qualify. The value
helper agrees in 164/179 raw bytes. Its +0x8e operand reaches the named
model reader in the probe and 0x3fdede0 in the target.

Two clean builds agree on the census and body. One relocation-qualified
visitor, zero raw-equal bodies. 724/759 bytes agree raw and 719/719
agree outside ten four-byte PC32, PLT32 and GOTPCREL fields with
addend -4. census.json records every name, offset and destination,
body hashes and exception data. The replay checks CIE, FDE and LSDA,
accounting separately for the personality, CIE reference, initial PC
and LSDA pointer. It checks end of map, key and value errors and the
duplicate-key branch and literal. Changing the key to CValidator yields
758 bytes. Shifted starts and opcode corruption fail. Replacing any
of the value reader, growth slot or collector with the corresponding
publisher report target still passes masking and fails binding. Each
displacement bit-flip control is also rejected.

## Limitations

The inner struct reader measures 3,844/2,527 bytes, growth 88/100 and
collector 447/441 (probe/target). No credit for helpers or the already
registered sequence visitor. No recursive, data, vtable or linked ELF
closure. No gate change. Next compare individual field defaults with
the aggregate default used here to isolate the reader mismatch.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python
3.12 with assertions, Capstone 5, pyelftools and GNU c++filt. Use fresh
outputs. Cargo.lock and build.sh select offline release builds with
ThinLTO, overflow checks, v0 symbols and 16 codegen units. Static
comparison only. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-evm-user-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/evm25-$i"; done
python3 -B "$p/replay.py" work/evm25-1 work/evm25-2 >work/evm25.log
cmp "$p/offline.log" work/evm25.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses census.py
with --register followed by make catalogue.
