# RE-005 #3912 · Action variant byte visitor at 0x4d63870 and D/U error calls

Component `action-wire`. Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `8d1ee70a25`. Offline static comparison only. Neither the
captured node nor the census harness ran.

## Evidence

Can a disjoint caller select the final four masked bytes of
`node115-fp-serde-4d63870`? The [visitor linker](../RE-007-alt-serde-visitor-links/)
placed 16 fields. Its 15,534/15,538 match left the PC32 field at +0x3c43
open. The [earlier behavior study](../RE-010-action-variant-bytes-115/)
already located the slice by inspecting that operand. Here the choice
is predicted again with the entire measured function hidden. The method
was developed with the target known.

The decoder FDE [0x48cccb0,0x48cd399) calls 0x4d63870 at 0x48cd0d1
and 0x48cd15b, then 0x4d67530 at 0x48cd186 in address order.
The latter FDE [0x4d67530,0x4d6861e) has this error path.

```
4d6838b  48 8d 0d 36 37 73 01  lea rcx,[rip+0x1733736]
4d68392  48 89 e7              mov rdi,rsp
4d68395  41 b8 5c 00 00 00     mov r8d,0x5c
4d6839b  48 89 c3              mov rbx,rax
4d6839e  e8 dd a9 a6 ff        call 0x47d2d80
```

The paired decoder calls and matching arguments suggest that
the string and byte visitors share their variant list and unknown-variant
helper. Three tables in .data.rel.ro reproduce all 92 ordered compiler
strings via RELATIVE relocations and lengths. Only 0x649bac8 is loaded
into rcx by that error path. The call target also matches the compiled
helper outside its relocation fields and loads the expected literals.
The byte visitor therefore gets disp32 0x01734611 at 0x4d674b3,
and the same helper at 0x4d674c5.

## Implementation and comparison

Two fresh builds of the existing [Rust EnumFam0 census](../RE-001-node115-first-party-serde-thinlto-census/harness/)
reproduce the archived object, all 17 relocation descriptions and
the referenced compiler helper records. The harness models variant names.
It does not reconstruct the payloads. The profile uses rustc 1.95.0,
ThinLTO, opt-level 3, overflow checks, serde 1.0.229 and tikv-jemallocator
0.6.0. See the locked harness and [build command](build.sh).

[link.py](link.py) uses RE-007's compiler extractor, candidate finder,
import bindings and registry updater. It reconstructs the whole body from
the unlinked object twice, filling the target text with 00 and ff in turn.
The eleven jump references use compiled arm offsets in .rodata. Each
destination already includes its section offset (ELF addend + 4), so
the disp32 is destination minus next PC. Other fields have addend -4.
The four external fields use the two allocator calls, UTF-8 conversion
and unwind-resume bindings. The remaining two use the paired visitor.
No field is copied from the measured text.

[Comparison](comparison.json) and [offline output](offline.log) show
a raw-equal FDE [0x4d63870,0x4d67522). Raw position counts rise from 15,470 unlinked to 15,538
placed. The previous candidate stays nested in the same shard entry.
The two alternative tables (0x644cc40 and 0x6467f98), a bit flip at each
field and each endpoint, and one-byte truncation or extension fail.
No extra extent or twin credit.

The linked compiler symbol and node FDE agree in size, all 1,231 CFI
instruction and padding bytes, CIE except the personality pointer, and
the 20-byte LSDA including call sites and cleanup. The comparison omits
the FDE addresses and metadata pointers. Recursive helper and personality
identity, whole-program layout and the full component denominator remain
open. No gate change. Next resolve the personality slot and internal helper calls.

## D/U visitors

The [wave 4 harness](../RE-001-node115-first-party-serde-wave4-census/harness/)
builds both enum and struct variants with the names D and U. The existing
enum attribution predicts the same unknown_variant body and literals as
EnumFam0. We use the paired Action error call above to select the helper
among four matching functions. We predict the nearest D/U table to the
Action table by absolute VA distance. This layout inference selects
0x649ba88 from three identical copies. The two other copies are at
0x643e0e0 and 0x648a598. All three measured bodies are hidden together.
The registry previously masked one PLT32 in each of these two visitors.

| ELF VA extent | Visitor | Object | Prior | Placed | CFI bytes | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| [0x4d63350,0x4d6340b) | visit_bytes | 163 | 183 | 187 | 51 | 17 |
| [0x4d63410,0x4d63450) | visit_str | 56 | 60 | 64 | 11 | absent |

The decoder at 0x49d4410 calls these visitors at 0x49d4831 and
0x49d48bb (bytes) and 0x49d48e6 (str). Both compare 0x44 and 0x55
for length one and call 0x47d2d80 on error, at 0x4d633b2 and 0x4d63446.
The meaning of the two tags in the enclosing application remains open.
The str visitor uses a zR CIE with no personality pointer.

Total over three distinct registered FDEs is 15,789 bytes raw-equal,
three raw matches, zero normalized-only and zero unmatched. The change
resolves 12 previously masked bytes. Controls reject three alternative
helper addresses and two other tables per visitor, bit flips in each
of 25 fields, both endpoints and both length changes for each function.

## Reproduce

From the repository root with cached dependencies, Python 3.12,
Capstone 5 and binutils 2.42, use new directories for the four builds.

```sh
d=research/work-items/RE-005-action-visitor-4d63870
bash "$d/build.sh" work/vis5-a
bash "$d/build.sh" work/vis5-b
bash "$d/build.sh" work/du5-a du
bash "$d/build.sh" work/du5-b du
python3 -B "$d/link.py" --builds work/vis5-a work/vis5-b work/du5-a work/du5-b
python3 -B "$d/link.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4d6838b --stop-address=0x4d683a3 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x49d4410 --stop-address=0x49d4af9 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4d63350 --stop-address=0x4d63450 artifacts/node/115/hl-node
python3 -B -m unittest tests.test_alt_serde_visitor_links_115 tests.test_action_wire_i3912_peer_relocations_115
```

Append `--write --register` to the four-build comparison to regenerate
and update the three existing entries, then run `make catalogue`. The replay without
build directories reuses the archived objects and recorded unwind hashes.
