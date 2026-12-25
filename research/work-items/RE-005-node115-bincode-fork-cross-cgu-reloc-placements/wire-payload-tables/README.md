# RE-005 #3907 · Which panic payload do both four-word reader errors use?

Serialization, Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 26942069b25415a7654b207f301d07ff52a85c7f. Static comparison.
All addresses below are ELF VAs.

## Evidence

wire-std-link stopped at 0x5c812d0 because the handler extents differ.
This link follows the two panic messages through the low-bit test at
0x5c812e0. The unwrap length 43 becomes 87 at 0x1680e64 and the
subtraction failure supplies 67 directly. Both odd words select the
branch to 0x5c8131a, which shifts right to recover 43 and 33, stores
the pointer and length and loads 0x64c3188 at 0x5c81339. The even arm
loads 0x64c31c0. Both calls (0x5c81312 and 0x5c81344) now use exactly
0x64ec640 with RELATIVE destination 0x5c9b316. The preceding seven
indirect destinations match with different slot addresses.

Toolchain symbol names identify the odd arm as StaticStrPayload.
Its table and the Any table returned by get have zero drop slots, size
16 and alignment 8. Matching raw zeros alone would miss displaced
methods. The replay checks complete RELATIVE maps independently.

| Table VA | Method destinations in slot order after header |
| --- | --- |
| 0x64c3188 | Display 0x5ca75c0, take_box 0x5ca6200, get 0x5ca61e0, as_str 0x5ca61f0 |
| 0x64c3e20 | type_id 0x5ca55f0 |

## Comparison and limits

Raw matches without masking include 88/88 table bytes, 5/5 relocation
destinations, 33/33 bytes across complete get, as_str and type_id FDEs
and the 16-byte constant at 0x4503e0. The constant comes from placing
the compiler's merged constant pool, with no copied target bytes.
Shifted tables, an altered addend and a shifted constant fail checks.

Linked versus target extents are handler 157/154, hook 500/476,
Display 19/23 and take_box 76/65. offline.log retains both complete
bodies per pair without aligned credit. Equal destination addresses
for these methods do not establish equivalent behavior. The even
arm table contents, cleanup and whole-ELF layout remain unresolved.
Next test whether the compiler's allocator call convention accounts
for the take_box size difference. No new registration or gate requested.

## Reproduce

From repository root with work/ present. Uses wire-std-link build
inputs and flags, installed licensed Rust archives, system DSOs,
Python and Capstone identified in offline.log. No captured execution.
Two independent builds yield the same ELF digest.

    d=research/work-items/RE-005-node115-bincode-fork-cross-cgu-reloc-placements/wire-payload-tables
    python3 -B "$d/check_payload.py" >work/tables3907
    cmp work/tables3907 "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)
