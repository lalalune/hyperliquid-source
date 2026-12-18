# RE-008 #3928 · Validator map and tuple paths

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base dde745ba14. Can we distinguish the validator map inside
CStaking.Delegations from other 20-byte keys and establish both ways
its rows are read? Partial static evidence. The shared L1Map visitor
belongs to foundation, consistent with the map-reader record in
RE-001-node115-foundation-owner-evidence.

## Reproduce

Run in the repository root on Linux x86-64 with Rust and Cargo 1.95.0
(59807616e, LLVM 22.1.2), Python 3.12, Capstone 5.0.7 and pyelftools
0.33. Use fresh build directories. The locked RE-008-alt-state-type-decoders
harness retains six iterator walks from RE-008-staking-cstaking-map.
The probe changes Delegations.validator_to_state to use CValidator
as indicated by RE-008-alt-pair-contexts. The script checks the
modified library digest before building with the full release profile,
ThinLTO, v0 symbols and import limit 95. The linker is disabled.
No target, object or probe runs.

~~~sh
p=research/work-items/RE-008-staking-validator-map
bash "$p/build.sh" val27-ra
bash "$p/build.sh" val27-rc
bash "$p/build.sh" val27-ctrl control
bash "$p/build.sh" val27-ctrl2 control
python3 -B "$p/verify.py" work/val27-{ra,rc,ctrl,ctrl2}/objects >work/val27.log
cmp "$p/offline.log" work/val27.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2789b10 --stop-address=0x2789fe2 artifacts/node/115/hl-node
~~~

Use --write on the Python invocation to regenerate the binaries and
census.json. Register with `python3 -B "$p/register.py"` and `make catalogue`.

## ELF observations

All addresses are original VAs. census.json records the E8 bytes and
both ends of each edge. The path begins at 0x182b7ab in 0x182ac30,
enters Delegations at 0x1ad4790 and calls 0x1965470 at 0x1ad4a53.

* Its map arm at 0x19655a5 calls [0x2789b10,0x2789fe2), FDE 0x113bf88,
  LSDA 0x23536c. The count at input +8 is capped at 16,384 for the
  initial allocation. Shifting by six gives at most 1 MiB. Zero skips
  allocation. The loop tests the original remaining count.
* The key call at +0x11b passes 10 and the bytes CValidator at
  0x5ee141. A result tag other than 9 branches at +0x12a to +0x30c
  before the value call. At +0x151 the value reader is 0x1c3e1f0.
  A result word equal to 2^63+1 enters the error path at +0x349.
  The same sentinel after construction selects +0x430 and the 13
  bytes duplicate key at 0x5f7454.
* The sequence arm at 0x1965653 calls 0x27d88d0. Its call at 0x27d89ab
  enters 0x1b03a10. Both routes call 0x17bf4a0 for the key, 0x1c3e1f0
  for the value and 0x2da9a70 for sorted construction. The tuple
  visitor references the same CValidator string. The two-field
  ValidatorState descriptor at 0x641ef60 distinguishes it from the
  three-field record with the same short name.

## Compiled comparison

Two builds agree. The Rust map and tuple routes instantiate the same
key type. The object relocation from the tuple reader actually names
User's newtype reader. The verifier requires that symbol and the
CValidator reader to share the same section, offset and bytes. The
name operand at the call site disambiguates them. Neither alias receives
additional credit.

The map visitor is 1,218 bytes against 1,234. The control disables
LLVM constant hoisting and yields 1,250. The target materializes
2^63+1 four times. The candidate keeps it in rbx and the control
restores four occurrences but changes register allocation. The
21 references are paired in instruction order with the target calls
and RIP-relative loads. This includes a deallocator loaded into rbx
at +0x3bf for the indirect call at +0x3fc. Only the full mismatch is
registered. No alignment or masks are applied to the visitor.

The sequence reader is 927 bytes in the ordinary builds. In both
control builds it is 876 bytes with the same unlinked body hash as
the legacy-symbol build in RE-001-node115-foundation-json-harness-neighbours.
Its 19 reference fields include the tuple decoder and the same
constructor, allocator slots and cleanup calls as the map path. Its
CFI and LSDA at 0x23919c agree. The full body adds 801 raw-equal and
800 unmasked bytes to this contextual comparison only.

Seven contextual helpers total 20,756 bytes. None agree raw throughout.
19,598 bytes agree raw and all 19,552 bytes outside 301 four-byte
relocations agree. helpers.bin retains the unlinked bodies. Fields in
census.json give object offsets, types 2, 4 and 9, addends and decoded
destinations. Addends are -4 except for jump table subarrays at 896
and 968. The check compares 1,440 relative entries, FDE instructions
and five LSDA tables. A one-byte truncation, a bit flip and removing
any one mask reject the affected comparison.

Five panic locations pointed to a different source filename length
in the initial build. The probe uses rustc path remapping to the
61-byte filename in #115. The check compares the descriptors and their
referenced text, including lines 569, 574, 588, 593 and 621. It also
checks the buffer error, two record descriptions and two Expected
vtables. The tuple method at 0x26a13d0 agrees outside its single
reference to the 17-byte tuple description. The other method at
0x5c4f180 is a pointer observation outside this lane.

## Limits

The measurements test the inferred types and decode paths. They do
not establish unique source names, independent link placement, the
remaining indirect targets, the map's unwind equivalence, transitive
helper closure or runtime behavior. No gate or denominator change.
Next isolate why disabling constant hoisting reproduces the sequence
arm but still changes register assignment in the map arm. Check the
load of the remaining row count before allocation against the ebx
assignment in #115.
