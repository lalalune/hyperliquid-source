# RE-001 #3906 · Margin table JSON value seed

Foundation, serde_json dependency. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference cd48e6e269. Can the value call from the JSON visitor be bound
to the consuming table conversion observed on the MessagePack path?

## Evidence

Original ELF virtual addresses. At 0x375db18 the JSON visitor at
0x375da20 calls [0x3f4a540, 0x3f4a632), a complete 242-byte FDE.
The registered visitor in [margin-table-rows](../RE-001-node115-foundation-margin-table-rows/)
is a control. Its third object relocation selects the exact
next_value_seed symbol used here. The 0x100002600 mask at 0x3f4a562
and the comparisons against 58 select tab, newline, carriage return
and space for skipping, and colon for the value path. Exhaustion at
0x3f4a596 stores 3. An unexpected delimiter at 0x3f4a617 stores 6.
Both reach 0x3ef1a90 via 0x3f4a5aa.

The call at 0x3f4a5d3 reaches 0x40ff620. The overflow flag after
comparing zero with the first result word distinguishes the high-bit
sentinel from other values. The latter branch at 0x3f4a5df reaches
the call at 0x3f4a608 through slot 0x64e4ce8. Its relative relocation
points to 0x3896d80. The prior visitor packet independently checks
that same slot for MessagePack at 0x374285d. The Rust names suggest
a MarginTableSerde wire record and a consuming MarginTable conversion.
The full grammar, inner type names and conversion behavior remain open.

## Implementation and comparison

The existing locked MIT margin-table-rows harness uses serde_json
1.0.154. Two clean builds give one relocation-qualified dependency
window, zero raw-equal functions, 223/242 raw bytes and 222/222 equal
outside five four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
The zR CIE agrees. The 44-byte FDE agrees outside the CIE reference
and initial PC. There is no LSDA. The replay checks the 256 possible
byte classes against the captured mask and branches. It rejects a
shift, a bit flip at each byte, the valid MessagePack reader 0x3349dc0
and a different panic Location with the same target coordinates.

The Location at 0x647dd08 refers to serde_json/src/read.rs at 570:9
versus 597:9 in this build. The probe/target helper sizes differ for
peek_error (207/102), the record reader (3654/3756) and conversion
(733/315). The allocator, helper bodies, transitive calls, vtables,
data and final placement remain unresolved. No gate change. Next
isolate the record reader's field dispatch at 0x40ff620.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
Capstone 5, pyelftools and GNU c++filt. The referenced build.sh
selects offline release ThinLTO, overflow checks, 16 codegen units,
v0 symbols and five jobs. Run from the root using fresh build paths.
Static only. Neither the capture nor the harness executable runs.

```sh
p=research/work-items/RE-001-node115-foundation-margin-value-seed
m=research/work-items/RE-001-node115-foundation-margin-table-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
(cd "$m" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$m/build.sh" "work/margin19-$i"; done
python3 -B "$p/replay.py" work/margin19-1 work/margin19-2 >work/mseed27.log
cmp "$p/offline.log" work/mseed27.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py --write. Registration uses census.py
with --register followed by make catalogue.
