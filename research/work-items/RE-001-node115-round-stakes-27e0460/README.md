# RE-001 #3906 · Round-indexed validator stakes

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d9b6bf8ebf. Can a single typed map account for the three sequence
arms reached through the two readers of `round_to_val`?

## Observations

[stakes.py](stakes.py) verifies the digest, ELF VAs, calls, consecutive
unwind boundaries and .eh_frame records. At 0x1a40228 and 0x1a40bde
in 0x1a40020 the destination is 0x1ba6650. At 0x1f91174 and 0x1f91383
in 0x1f90ec0 it is 0x2d68f00. Both parents load `initial_round` and
`round_to_val`. The length after the 0x1f9132a load is 12, excluding
the adjacent l.

| Access | Call site | Visitor [start, end) | Element reader | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|
| Copied byte | 0x1ba6b48 | [0x27d0ef0, 0x27d125d) | 0x264dd40 | 798/877 | 797/797 |
| MessagePack array | 0x1ba6833 | [0x27e0460, 0x27e07db) | 0x1a82bb0 | 820/891 | 819/819 |
| JSON sequence | 0x2d68ff1 | [0x27f5150, 0x27f540b) | 0x1dd1490 | 637/699 | 635/635 |

At 0x1dd1601 the JSON element reader calls 0x1f97ac0. The latter
references `validator_to_stake`, `max_n_validators`, `hv` and the
expectation `struct CValidatorStakes with 3 elements`. The two binary
arms cap initial allocation at 0x3333 rows, the integer quotient of
1 MiB and 80. All three scale indices by 80 and share the grow slot
0x64e67a8, builder 0x2da65e0 and duplicate-key text at 0x5f7454.
The copied-byte arm passes a single u8 to a tuple visitor. Matching
that rejection path does not show a successful row decode.

## Reconstruction and controls

[The probe](src/lib.rs) uses the MIT RE-008 state types and the
RE-001 wave 5 SmallMap. The observations support the layout of
`EpochValues<CValidatorStakes>` with a Round key. Type aliases and
the identity of the enclosing record remain inferences. The probe
roots the validator set iterator and a separate stakes decode. In
an exploratory build with the iterator alone the three lengths in
table order were 861, 875 and 715. The cleanup of a temporary called
the pair drop. Including the stakes decoder produced the separate
value drop at 0x2782c30, while the element cleanup calls 0x22fbda0.
The roots control code generation and do not identify original crate
boundaries.

Two clean locked rustc 1.95.0 ThinLTO builds reproduce three distinct
bodies. Zero raw-equal functions, 2255/2467 raw bytes, 2251/2251
outside 54 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
[The census](census.json) records each symbol, field, destination, CFI
and 212 LSDA bytes. The replay changes the entry, scaling shift and
final call opcode in each body. It also redirects each field once.
All 54 redirections survive the mask and fail destination checks.

[Offline results](offline.log) include separate comparisons of the
three element readers, the 511-byte builder and 4725-byte JSON value
reader, with field offsets, types, addends and signed linked words.
Their non-field bytes and unwind streams match. Helper destinations
have weaker checks than the explicit lists for the three visitors.
No helper registration. The 216-byte pair cleanup at 0x22fbda0
still uses JO where the source has JNO with reordered blocks. Next
isolate that branch layout. Grow, sorting, remaining callees, data,
complete vtables, CIE, final link and whole ELF identity stay open.
No gate changes.

## Reproduce

From the repository root with locked dependencies cached on Linux
x86-64, run the following. Tool versions are in the log. The script
reads the objects and target without executing either binary.

```sh
p=research/work-items/RE-001-node115-round-stakes-27e0460
bash "$p/check.sh" >work/round-stakes.log
cmp work/round-stakes.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Registry overlap

Main covers the three ranges as `node115-dcopy-27d0ef0`,
`node115-dcopy-27e0460` and `node115-dcopy-27f5150`. This independent
typed build and its helper comparisons add no windows or bytes to
the catalogue.
