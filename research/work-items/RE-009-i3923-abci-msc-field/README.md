# RE-009 #3923 ABCI checkpoint field msc

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference c2c8a2aa60. Can the writer enclosing the
[uts field](../RE-009-i3923-abci-rmp-serde-wave12/) be reconstructed
and distinguished from other maps of seven fields?

## Evidence

All addresses are ELF VAs. 0x422ed40 calls 0x3c13960 at 0x422ee82.
At 0x3c1492b the latter passes r15+0xa38 in rdx to the call at
0x3c1493a. It tests the returned tag and branches out on failure.
The callee occupies **[0x3d30050, 0x3d30456)** in .text. At 0x3d30071
the serializer flag at +11 controls emission of the key msc (0x7b9f57).
The named path calls 0x3d4f6d0 for a map of seven, the positional
path calls 0x3d50270 for an array of seven. Field writes short-circuit
on error. Named keys go to 0x41c6110.

| Key | Record offset | Observation |
| --- | ---: | --- |
| apw | 32 | 0x3d3010a loads xmm0 for 0x4199450 |
| ape | 56 | Boolean marker 0xc2 OR flag, 0x3d3017b calls 0x3d52310 |
| tse | 57 | Same operation with a call at 0x3d301e6 |
| mts | 40 | Word passed to 0x3d517e0 at 0x3d3023c |
| nts | 48 | Word passed to 0x3d517e0 at 0x3d30281 |
| uts | 0 | 0x3d30299 calls 0x3d33220, which names uts and calls 0x418db90 |
| scri | 58 | 0x3d302a9 loads the byte, 0x3d302c0 calls 0x3d34470 with key length four |

0x3d517f0 compares against 256, 0x3d51810 tests the sign bit of
the low byte in the small path, and the larger path reaches
0x3d51d10, 0x3d51f40 and 0x3d520d0. This supports unsigned MessagePack
integers. Duration, user keys and LocusMisc are interpretations from
the [reader model](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/exch.rs).
The writer does not establish their units or defaults.

## Reproduce

Use Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7 and
pyelftools 0.33 from the repository root. The two fresh builds use
the [token probe and lock](../RE-009-i3923-abci-aqav2-token/) and its
MIT quote-token base with serde 1.0.228, rmp-serde 1.3.0 and rmp 0.8.14.
Release opt-level 3, overflow checks, ThinLTO, 16 CGUs, four jobs,
-Csave-temps. The fetch step is optional with a populated cache.
No linked program runs.

```sh
p=research/work-items/RE-009-i3923-abci-msc-field
python3 -B "$p/rebuild.py" work/msc-a --fetch
python3 -B "$p/rebuild.py" work/msc-a
python3 -B "$p/rebuild.py" work/msc-b
python3 -B "$p/verify_misc.py" work/msc-a work/msc-b >work/msc.log
cmp "$p/offline.log" work/msc.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to verify_misc.py. From the unregistered
base run `bash "$p/register.sh"` then `make catalogue`.

## Comparison and limits

The raw compiler symbol in bodies.bin has 947/1030 equal bytes.
All 926 bytes outside seven PC32 and nineteen PLT32 fields match.
Each field is four bytes with addend -4. census.json retains the
native bytes, relocations, destinations, helper results, CIE and
placed FDE. No LSDA or vtable operand in this caller. Both builds
agree. Exactly one same-size target FDE passes the fixed-byte scan.

The two enclosing probe types keep msc out of line. An extra record
with varied boolean keys preserves the dynamic key arguments for scri.
In scratch, specializing that key yielded 1018 bytes. Passing a plain
f64 instead of the duration adapter also changed the load schedule.
In both builds the scir control passes code comparison but fails the
literal check. A u64 final field gives 1029 bytes. The checker changes
one bit at each fixed byte and each destination and tests both
one-byte extent changes.

Eight of ten distinct direct helpers match outside their relocations.
The duration adapter is 56 bytes against 486. The checker separately
compares the [borrowed f64 body](../RE-007-risk-borrowed-f64/) at
0x4199450. write_uint is 788 bytes against 626. No helper or twin
credit. Recovering the integer writer's inlining, nested map types,
deeper call placement and full ABCI identity remains open. No gate change.
