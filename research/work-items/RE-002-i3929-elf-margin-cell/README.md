# RE-002 #3929 / #11363 · Built-in margin storage and Once dispatch

RR04 ELF integration, risk and Rust std. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `e581b217f3`. Static comparison, no gate or registry change.

## Evidence

The [resolver](../RE-007-node115-margin-resolver/README.md) identified
the initial pointer and two methods but left vtable bodies and static
placement open. [Registration](../RE-007-node115-margin-table-registration/README.md)
uses a pointer to row 50. These facts explain why the
[data audit](../RE-002-node115-data-objects/README.md) splits a single
Rust static into four objects, each with zero compared bytes.

| Linked .data VA | Bytes | Interpretation |
|---|---:|---|
| 0x64fb8f0 | 8 | RELATIVE to 0x38dfb50, inside storage for row zero |
| 0x64fb8f8 | 1592 | Rest of rows 0 through 49 |
| 0x64fbf30 | 6592 | Rows 50 through 255 |
| 0x64fd8f0 | 8 | State dword initially 3, then four zero bytes |

The built BUILTINS symbol is exactly 8,200 bytes with one R_X86_64_64
at offset zero. Its 8,200 file bytes match, including the zero pointer
storage. The **8,192 non-pointer bytes** include the state. No initial
pointer equality is claimed. The probe's initializer is a 14-byte
call_once thunk calling try_from_fn_erased. The node's is 1,450 bytes,
including an insertion at 0x38dfca5 and collection calls at 0x38dfd0f
and 0x38dfd1a. They differ in implementation. No live cell was read.

Resolver 0x3c43150 names this same compiled symbol four times. PC32
addends −4 and 8188 separate the base and state. For ID < 50 the
resolver adds 32 times ID. IDs ≥ 50 go to custom lookup. Separately,
at 0x3c41bb6 the LEA selects the first byte past the 50-row prefix
and stores it at RSP+32 in the argument to 0x38b4cb0 via 0x64e94f0.
Both paths test the same state and on nonzero pass a pointer to a
stack word pointing to the base pointer's stack slot. They use
0x646ea10 in RCX and call 0x5c87d50 through 0x64df9f0.

For initial state 3 and ESI=1 the uncontended claim at 0x5c87d93
changes the state to 1. At 0x5c87e44 the driver calls **[RAX+32]**,
using saved RCX. Thus 0x646ea30 selects 0x38db280. Slot 0x646ea28
selects 0x38df550 and has identical unlinked method bytes. The
destination follows from slot order. Code equality alone cannot
distinguish the two. The 40-byte vtable header and slots agree before
relocation and both methods match outside fields. The invoked method
clears the captured option, checks poisoning, calls through the first
word of the storage and copies 0x2000 bytes through the memcpy import
at 0x64df508. The state is outside that copy. The initializer's own
copy at 0x38e0088 uses the same length and import. This traces one
success path without establishing runtime scheduling or panic behavior.

## Implementation and comparison

The existing MIT risk probe imports margin_resolver.rs and margin_tiers.rs
from src/clearinghouse. The checker follows unlinked section references
in its ThinLTO build. It reads .rela.dyn, complete FDEs and actual
object relocations. VA to file offset deltas are zero for .rodata,
0x1000 for .text, 0x2000 for RELRO/GOT and 0x3000 for .data.

Six complete FDEs, five distinct unlinked body hashes. Zero raw-equal
functions, six equal outside 33 four-byte PC32, PLT32 or GOTPCREL
fields. 1,124 of 1,244 bytes raw equal, 1,112 of 1,112 outside fields.
Parsed unwind records agree. In addition to the resolver, methods and
driver these include 0x5c9d1a0 and 0x1680c10. The four driver jump
table edges, three panic strings and three std Location records with
their paths match. The custom miss Location 0x64768c0 differs from
the probe. The old resolver's lookup wrapper remains 285 vs 283
bytes. Both unequal extents retain full hashes. The actual initializer
target, custom search, registration body, panic and panic_fmt callees,
external implementations and final section order remain outside matched
closure. Existing function windows overlap. No new coverage claimed.

Controls include a displacement shifted four bytes into state padding
that passes code masking, exchanged method destinations, the neighboring
rows 49 and 51, a shifted static, six cell corruptions and a flip of the
first instruction byte of each match. In offline.log, body rows give
VA, end, FDE VA, object section, size, raw and outside-field equality
then object and target hashes. Field rows give offset, relocation type,
addend, raw operand, linked destination and object name. Block rows
preserve selected raw instructions and resolved disassembly.

## Replay

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33
and Capstone 5.0.7. From the project root, two independent builds gave
the same log. The probe and node are never executed.

```sh
p=research/work-items/RE-002-i3929-elf-margin-cell
for i in A B; do
    bash "$p/build.sh" "work/i15lazy$i"
    python3 -B "$p/check.py" "work/i15lazy$i" > "work/i15cell$i.log"
    cmp "$p/offline.log" "work/i15cell$i.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next reconstruct the initializer through a single-entry tree and the
40-byte row conversion at 0x3db1bd0 followed by 0x3cc5bd0.
