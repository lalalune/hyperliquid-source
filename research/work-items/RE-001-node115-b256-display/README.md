# RE-001 #3929 · B256 Display and the two SSSE3 entry shapes

Static Linux x86-64 node #115 comparison at
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 34abd96e43 with previous lane packets. Scope is three unattributed
S3 FDEs (120717, 120758, 120759) plus a check of the previously registered
helper 0x5bd9eb0. Allocation is foundation. The reference formatter belongs
to rust-core, the concrete formatter and encoder to vendored-crates.

## Reproduce

From repository root on Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. If the lock inputs are absent, first run
`cargo +1.95.0 fetch --locked --manifest-path "$p/Cargo.toml"` with p below.

```sh
p=research/work-items/RE-001-node115-b256-display
for d in work/i5b256-a work/i5b256-b; do
  python3 -B "$p/replay.py" --check "$d" > "$d.log"
  diff -u "$p/offline.log" "$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

The first two runs used --record then --register, followed by make catalogue.
The probe takes a formatter address. The replay builds the locked dependencies
offline, compiles the two variants separately at -O with overflow checks,
ThinLTO and saved objects and uses true in place of the final linker.
It never runs the probe or capture. The release settings and pin combination
are sufficient for these bounded comparisons. They do not recover the Cargo graph.

## Observations and attribution

The [F4 trace](../RE-002-node115-bit9-f4-trace/README.md) established the
restricted entry mask and the 32, 2, 2 input lengths. The new comparisons
tie it to the value formatter, distinguish the reference case and account
for the other helper's different entry. Coordinates are ELF VAs, ends exclusive.

| FDE | compiler symbol role | codegen units | raw agreement | outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x5bda6f0..0x5bda91f | Display for &B256 | 16 | 520/559 | 515/515 |
| 0x5bddcb0..0x5bdded8 | FixedBytes<32> Display | 1 | 522/552 | 508/508 |
| 0x5bddee0..0x5bde00f | const-hex encode_ssse3 | 1 | 287/303 | 287/287 |
| 0x5bd9eb0..0x5bd9fef | existing encode_ssse3 | 16 | 303/319 | 303/303 |

* The LEA at 0x5bd8238 in 0x5bd7df0 takes the first formatter address.
  Five LEAs in 0x5bdbf30 take the second at 0x5bdc7b2, 0x5bdc809,
  0x5bdc844, 0x5bdc9cf and 0x5bdca02. The reference variant loads
  the pointer through rdi. Both test the alternate flag, build a 0x prefix
  and use either all 32 bytes or two bytes at each end with an ellipsis.
* Slot 0x64dfa60 points to the detection cache 0x6500098 and 0x64dfa68
  to 0x5cadd50. The three calls at 0x5bda842, 0x5bda87b, 0x5bda8fc
  reach the 319-byte form. The calls at 0x5bdddf1, 0x5bdde30,
  0x5bddeb5 reach the 303-byte form. Both compiler objects supply
  the nibble mask (0x4503b0) and lowercase alphabet (0x455d40).
* The smaller encoder starts with 89 f0 83 e0 30. The other uses
  0x7ffffffffffffff0. Two other call sites at 0x5bdb989 and 0x5bdbb1f
  pass lengths from registers to the general encoder. Limiting the known
  callers explains the restricted range as a compiler specialization.
  This is an inference. Changing the value probe to 16 units also yields
  a 319-byte helper while retaining the 552-byte formatter. Changing the
  reference probe to one unit yields a 303-byte helper. Thus checking
  only the formatter cannot distinguish these cases.

## Results and gaps

Two independent builds match [display.bin](display.bin) and
[records.json](records.json). Three new relocation-qualified extents,
zero raw-equal. Of 1,414 bytes, 1,329 agree raw and 1,310/1,310 agree
outside 26 compiler-issued PC32, GOTPCREL and PLT32 fields of width four.
The helper at 0x5bd9eb0 is stored separately as existing_helper with
no new registration. [offline.log](offline.log) records raw differences
and rejection of a flipped opcode, a shortened extent and each changed
four-byte destination in all four bodies. There are no LSDAs in these FDEs.

The two final indirect formatter writes at 0x5bda912 and 0x5bddecb use
slot +24. Their dynamic sinks, cache initialization body, full CFI, linked
data layout and caller reconstruction remain open. No gate change. Next
compare the surrounding RPC formatter at 0x5bdbf30 using the five
value-formatter references as discriminants.
