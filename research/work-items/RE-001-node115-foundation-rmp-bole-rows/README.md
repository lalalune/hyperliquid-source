# RE-001 #3906 · Which User map contains the Bole token legs?

Foundation on Linux x86-64 hl-node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bb8ab844fc. Static analysis of one complete map reader and its
immediate dependencies. No runtime or gate claim.

## Evidence

ELF virtual addresses, half-open .eh_frame ranges. The call at 0x30b5e45
in 0x30b5d10 reaches 0x3743e90..0x374434d. This visitor passes User
(0x45a0ec) to 0x2f660a0 at +0x13c and calls 0x306f9f0 at +0x174.
The latter calls 0x33c42b0 at both +0x294 and +0xa19. That decoder calls
0x3738070 at +0x135. The nested visitor takes the BoleToken and LegMap
names from 0x7c8b4b and 0x7c8b42. This chain supports the BoleUserState
interpretation independently of the 80-byte stride.

The outer and nested capacity comparisons at +0x19 give 13,107 and 26,214
rows, respectively. Both skip allocation for zero at +0x30. These caps
equal floor(1 MiB / stride). Helpers 0x43bc0c0 and 0x43bbc60 load 80
and 40 at +0x2c. The outer builder at 0x3cb7680 is followed by a branch
to duplicate key at +0x445. Error cleanup calls 0x3da33b0, which calls
0x39077c0 at +0x106. Allocated storage is released through slot 0x64df4a0.

## Implementation and comparison

The MIT RE-008-alt-exchange-book-rmp L1Map decoder is instantiated with
User and BoleUserState. The library exercises Vec push and unique row
construction. The binary crate imports the re-export and retains the
BoleToken map iterator methods. Using the type directly from the dependency
in control.sh instead produces 1,212 bytes and a direct call at +0x2eb.
The linked probe and target both have a six-byte indirect call at that
site. The target slot 0x64e6858 resolves to 0x43bc0c0. Original crate
partitioning remains unknown.

One registration, 1,143 of 1,213 raw bytes equal, 1,141 of 1,141 equal
outside 18 four-byte PC32, PLT32 and GOTPCREL fields, each addend -4.
The replay checks targets separately, rejects mutations to each masked
operand, two opcode mutations and a one-byte shift. Two clean builds agree
on the visitor bytes and census. Compiled LSDA bytes match. The CFI check
excludes the personality pointer, CIE reference, initial PC and LSDA
pointer and checks their references separately. The personality slot
0x64efa28 resolves to 0x5cad7b0. The nested 671-byte reader qualifies
with 620 raw bytes equal and remains a control under the prior registration
node115-alt-decode8-3738070.

## Reproduce

From repository root on Linux x86-64, Python 3.12, Capstone 5, pyelftools
0.33, GNU c++filt, rustc 1.95.0 and LLVM 22.1.2. The locked offline build
uses ThinLTO, 16 codegen units on the binary crate, overflow checks and
v0 symbols. Only the saved objects are inspected. Use fresh directories.

```sh
b=research/work-items/RE-001-node115-foundation-rmp-bole-rows
(cd "$b" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$b/build.sh" work/bole-clean14-$i; done
bash "$b/control.sh" work/bole-negative14
python3 -B "$b/replay.py" work/bole-clean14-1 work/bole-clean14-2 --control work/bole-negative14/target >work/bole-check14.log
cmp "$b/offline.log" work/bole-check14.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$b" --verify
python3 tools/byte_window_overlaps.py
```

Capture used replay.py with --write. Registration uses the census command
with --register followed by make catalogue.

## Results and limitations

The symbol-based checks in census.json qualify the User decoder, custom
error, tuple and Vec drops outside their fields. They do not bind their
transitive callees. Other helper lengths differ (compiled/target), including
the value decoder 6303/6208, growth 88/100, builder 484/481 and vector
cleanup 966/340. No vtable was found in the outer visitor. Indirect target
bodies, recursive data, unwind closure, final placement and ELF identity
remain open. Next isolate the iterator step in the cleanup at 0x3da33b0.
