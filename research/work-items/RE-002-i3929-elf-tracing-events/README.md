# RE-002 #3929 · ELF tracing event arguments at 0x179daa4 and 0x14d0640

RR04, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static dependency evidence against checkout
`50d2435117ad45cdfb80fe3ad493a14c62aba663`. No new windows or gate claim.

## Evidence

The [Value study](../RE-002-i3929-elf-tracing-value/README.md)
found eleven shared vtable loads but left the arguments unverified.
Both paths in **all eleven** now have witnesses from the metadata
load through the live stack objects to RDI at the call to
[0x5d004c0](../RE-002-node115-tracing-dispatch-link/README.md).
Ten pairs have different message addresses. The two h2 send.rs sites
at lines 88 and 92 have distinct metadata but use the same literal
and the same instruction to load it. Counting messages alone loses a site.

| Shared LEA | Table | Dispatch | Callsites in path order | Literal VAs |
| --- | --- | --- | --- | --- |
| 0x179daa4 | 0x6418a60 | 0x179daf1 | 0x64f1708, 0x64f1720 | 0x44ba3d, 0x432a84 |
| 0x14d0640 | 0x63fa5a0 | 0x14d0684 | 0x64f1768, 0x64f1798 | 0x44e36c, 0x442d5e |
| 0x17a0dfa | 0x6418ca0 | 0x17a0e3e | 0x64f17f8, 0x64f1810 | 0x498e9c twice |

In h2 peer.rs the first pair distinguishes the two stream initiator
errors. The 679-byte ensure_can_open body at 0x179d900 has the
two message PC32 fields at decimal +381 and +185 respectively.
In Send::send_reset at 0x14d00e0, +347 and +1328 distinguish a
previous reset from a closed stream with a flushed send queue.
The shared check_headers field is at +521 from 0x17a0bd0.

The denominator is 912 distinct (FDE, callsite) pairs with exactly
one field named message in the [registration paths](../RE-002-i3929-elf-tracing-paths/README.md).
861 paths in 355 FDEs validate, covering 443 callsites, 850 loads
and 58 tables. The other 45 path searches and 6 argument checks
remain open. Of the latter, three fail at the field, two at the table
entry and one at the message. Multi-field events are outside this test.

For each witness the checker re-reads the RELATIVE cycle C to M to C,
verifies the xref bytes and reconstructs an intraprocedural predecessor
graph over a decoded FDE. Search backwards at most 64 steps from
the LEA to the field count and separately through moves to a GOT
load, respecting SysV call clobbers. Exclude multiple recovered callsite
origins at one metadata load. Follow the fallthrough or direct JMP
to dispatch within 60 instructions. Resolve preloaded stack addresses
over a compatible predecessor path bounded at 192 steps. Track moves,
LEAs and 16-byte copies, invalidate overlapping stores and discard
unknown arithmetic results. Conditional edges are possible paths.
This does not solve branch predicates, indirect jumps, or prove reachability.

Observed words in bytes from each base support this layout inference.

* RDI points to an event with 1 at +0, the value set at +16 and M at +24.
* The set contains an entry pointer, 1 and M+48. The entry contains
  a field pointer, a message pointer and the table. Its RELATIVE method
  at +24 is 0x5d00090.
* The field contains the field array pointer, 1, C, the callsite vtable
  and index 0. The message holds a literal address and either an odd
  tagged length (389 paths) or a stack pointer (472 paths).
  Format argument values are outside the claim.

## Compiled comparisons

[offline.log](offline.log) reports 522 matching (source family, VA,
literal) groups across 463 distinct VAs and 325 byte sequences.
The union is **17,454 raw-equal .rodata bytes** with no masks.
Group counts are 194 h2, 97 vendored Hyper, 219 fork Hyper,
9 alloy-trie and 3 jsonrpsee-core. File paths in M select families.
Literal equality alone cannot uniquely select a version or caller.

Each match requires an executable section's RIP-relative LEA with a
real R_X86_64_PC32 to the first compared byte. Resolve the symbol
value plus addend plus four in a relocation-free read-only section.
Static strings also need consecutive stores of the LEA result and
twice the length plus one. This excludes prefix hits such as the
four-byte poll in a longer string. For formatted messages compare
through the zero terminator using the observed short literal and
0xc0, 0xc1 and 0xc5 format tags. Reject truncation, a changed
first byte, a shorter tagged length, and at each join a shifted
table and a missing RDI setup.

For 316 of the 861 paths, the four sibling census files below give
a relocation-qualified function. **All 316** also match the literal at
the same PC32 operand in an object section with the census body SHA-256,
complete FDE size, identical relocation list and equal bytes outside
those fields. These include 14 join paths and 8,135 distinct literal
bytes. The patched client alone missed both parse_headers paths
at 0x2b00960. The public Hyper 0.14.16 harness reproduces +327 to
0x606418 and +815 to 0x6063f4, the reset and set timer messages.
The other 545 paths have literal witnesses only in this comparison.

The 136 disjoint FDEs use 91 source hashes. All 136 are qualified,
zero raw-equal. Of 211,495 bytes, 187,491 agree raw and 186,595
of 186,595 agree outside four-byte compiler fields. Earlier censuses
retain the source bodies and complete relocation offsets, kinds and
addends. No additional function or twin credit. Other relocation
targets, helper bodies, unwind and link placement remain open.

Rows event and join use hex ELF VAs and RSP offsets. Payload is the
tagged word or stack offset. The last columns give FDE-relative
instruction offsets for the origin and argument path, then any
additional stack-address prefix. Bytes rows concatenate the metadata
load through call in path order. Literal rows give raw hex, candidate
count and first witness (object, code section, field offset, data
section, start, section size, instruction bytes). Body rows give
length, raw equal, unmasked, census ID, digest, object and section.
Bound rows give FDE, callsite, literal and the exact object coordinates.
Object indices and offsets are decimal. Node file offsets equal VAs
for literals, subtract 0x1000 for code, 0x2000 for RELRO and GOT,
and 0x3000 for mutable data.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33,
Cargo and rustc 1.95.0. Run from repository root with the sibling
locked dependencies cached. Reuse prior A/B directories if present.
The builds use the original manifests, licenses and release settings
from the h2-tracing-log, hyper-fork-tracing-log, alloy-trie and
jsonrpsee-itoa censuses plus the patched client from the paths packet.
No captured or probe executable runs. Two build trees gave identical logs.

```sh
r=research/work-items/RE-002-i3929-elf-tracing
p=$r-events
for d in A B; do
    bash "$r-metadata/build.sh" "meta10$d"
    bash "$r-paths/build.sh" "fork10$d"
    bash "$r-value/build.sh" "fork10$d" "thin10$d"
    bash "$p/build.sh" "events10$d"
    python3 -B "$p/check.py" "work/meta10$d" "work/fork10$d" \
        "work/thin10$d" "work/events10$d" >"work/events10$d.log"
    cmp "$p/offline.log" "work/events10$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next resolve the indirect jump at 0x14de06e following the metadata
load at 0x14de01b for 0x64f36a0. Keep alternative paths separate.
