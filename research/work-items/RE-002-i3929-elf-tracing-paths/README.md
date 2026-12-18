# RE-002 #3929 · Tracing registration through 0x64df768

RR04 ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `3fa6a135961fe836884a22a9c5c963e15c03d50f` plus the
[metadata comparison](../RE-002-i3929-elf-tracing-metadata/README.md).
Static dependency evidence only. No new registry entries or gate credit.

## Findings

All 571 metadata cycles have code references. A caller here means a
distinct .eh_frame FDE with a decoded reference. Following the pointer
placed in RDI at each call through GOT slot 0x64df768 gives 1,241
distinct (caller, mutable callsite) pairs in 432 FDEs. Each pair has
one registration instruction. All 571 callsites participate.

| Addressing | Distinct callsites | Registration paths | RIP references |
| --- | ---: | ---: | ---: |
| Via GOT | 328 | 992 | 2,715 pointer loads |
| Direct | 243 | 249 | 249 LEAs, 516 metadata loads, 249 interest loads |

Each indirect callsite has one distinct R_X86_64_RELATIVE GOT slot.
The 328 slots and the registration slot account for 2,632 zero
file bytes with 329 checked addends. These are separate from the
metadata records. The registration slot targets the 236-byte
[DefaultCallsite::register](../RE-002-node115-tracing-callsite-registration/README.md)
FDE at 0x5d000d0. Its attribution uses the earlier code study.
This does not select a unique tracing-core version.

[offline.log](offline.log) retains every path and every reference.
The table uses hexadecimal VAs, exclusive FDE ends, raw call bytes,
metadata M, mutable callsite C and GOT slot (0 for direct). The last
two columns give the instruction offsets from FDE start on a witness
path to the call (call excluded), then every RIP reference to that
callsite in the FDE with its raw bytes. Subtract 0x1000 for .text
file offsets, 0x2000 for .data.rel.ro and .got, 0x3000 for .data.
.rodata VAs equal file offsets.

For example the load at 0x14f7d1a reaches GOT 0x64e0800, which points
to 0x64f34a8. R15 preserves the address across a call and supplies RDI
at 0x14f7ee0 before the call at 0x14f7ee3. This is the fork HTTP/1
io.rs:334 event at 0x645df30. Two other FDEs register this same site.
Changing the transfer to RSI or the call displacement by one fails
to recover that argument or call respectively.

## Compiled comparison

Build the existing [client patch](../RE-002-i3929-p01-hyper-fork-client/README.md)
against Hyper 0.14.16 with its locked features. Compare the unlinked
Rust object to the node using the sibling decoder for both the
original baseline and the patched source. No target addresses are
placed in the object. No bytes are masked in the data comparison.
Compare raw 120-byte metadata, 24-byte mutable object, field array
and vtable, relocation positions, string contents and reverse edge.
The vtable methods reuse the baseline tests. The new setter and
metadata getter match raw. The private type getter still has a PC32
field at +6 and a different 16-byte TypeId. The log preserves it.

The patched build retains all 141 original fork matches and adds 17
distinct pairs including 0x645a248 and 0x645d3a8. Seven are in
client/connect/http.rs and ten in client/client.rs. This brings the
fork to 158/160 and the combined comparison to 568/571. Each matched
fork payload has a unique source META candidate. Shared arrays,
vtables and strings are counted by union of addresses.

| Matched pairs | Record and table bytes | RELATIVE slots | Outside slots | Additional .rodata |
| ---: | ---: | ---: | ---: | ---: |
| 551 | 83,872 | 4,672 | 46,496 | 39,999 |
| 568 | 86,384 | 4,812 | 47,888 | 41,014 |

Two residual fork events have independent caller evidence. In each
compiled function a PC32 field reaches the message and other PC32
fields reach the callsite and its interest byte. The node has the same
message and the associated registration argument within one FDE.

* At 0x2e7d610 the LEA at 0x2e7d8fa points to the 43-byte scheme,
  host and port format at 0x438ef0. The get_host_port candidate
  has 912 bytes against 964. Metadata 0x645a180 gives line 287
  against 280.
* At 0x2e8c660 the LEA at 0x2e8c737 points to the 23-byte pending
  upgrade fulfill message at 0x62269c. Pending::fulfill has 402 bytes
  against 430. Metadata 0x645ccc0 gives line 217 against 236.

Only byte +12 differs in the two raw metadata comparisons. The
relocated event names also differ by line. Both assignments are
inferences. Neither receives match credit. The private span at
0x6401378 has a direct registration path in 0x15d6730 and no source
comparison. The checker rejects one-byte shifts of both messages
and five payload changes per newly matched pair.

## Method and limits

Scan .text for disp32 endings reaching C, C+16, GOT(C) or the
registration slot. Decode from FDE starts with Capstone and require
a final RIP-relative field with the reported destination. Re-decode
the complete caller FDEs. Walk predecessors backward from RDI up to
64 instructions, following register copies and direct branch edges,
stopping on other writes. Calls preserve only SysV callee-saved
integer registers in this model. Require exactly one recovered site
per call and equality with the independently enumerated reference
pairs. The log gives one path per call. The search excludes indirect
jump edges, stack spills, instructions with trailing immediates and
code outside FDEs. It establishes static paths, with no guarantee of
feasibility, dominance, runtime counts or complete code coverage.

## Offline replay

Linux x86-64, rustc and Cargo 1.95.0, GNU ar 2.42, Python 3.12.3,
NumPy 2.3.5, Capstone 5.0.7 and pyelftools 0.33. Use cached locked
crates including hyper-tls 0.5.0. The patch applies in fresh work
directories. Cargo uses the existing lock and release profile with
LTO disabled, one final crate codegen unit and source path remapping.
No captured execution. The object hash includes registry paths and
can change on another host. These two builds and reports agreed.

```sh
p=research/work-items/RE-002-i3929-elf-tracing-paths
b=research/work-items/RE-002-i3929-elf-tracing-metadata
for d in A B; do
    # Omit the following line if the sibling builds already exist.
    bash "$b/build.sh" "$d"
    bash "$p/build.sh" "fork8$d"
    python3 -B "$p/check.py" "work/$d" "work/fork8$d" >"work/replay8$d.log"
    cmp "$p/offline.log" "work/replay8$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Exact linker placement, complete caller identity, the private source,
fork edits and unwind bytes remain open. Next test the two caller
extents under the client probe's ThinLTO settings.
