# RE-011 · #3922 · Cancellation of a forwarded raw transaction

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Slice A, evm-rpc. Base `a3b36188d`, Batch 10 request poll and vendored
bytes 1.11.1. New Rust and Python are MIT. The forwarder poll and Batch 10's request poll
reach these three previously unregistered first-party cancellation paths.
All ranges are ELF virtual addresses, with exclusive ends. No gate changes.

| Frame destructor | FDE | Bytes | Raw equal | Relocations | LSDA rows |
| --- | --- | ---: | ---: | ---: | ---: |
| Inner send | 0x174dad0..0x174db7e | 174 | 160 | 5 | 5 |
| Timed request | 0x174dba0..0x174dc5a | 186 | 168 | 5 | 3 |
| Timed body read | 0x174dc60..0x174dcf2 | 146 | 130 | 4 | 3 |
| Total | | 506 | 458 | 14 | 11 |

## Reproduce

From the repository root with rustc 1.95.0, Python 3 and pyelftools 0.33, run

```sh
p=research/work-items/RE-011-i3922-send-raw-cancel
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild
```

The verifier builds the vendored bytes library and compiles send.rs as a
single codegen unit with edition 2021, -O, overflow checks and --emit=obj.
timeout.rs uses the locked dependencies of RE-011-i3922-forwarder-response-drops/harness
including hyper 0.14.16, tokio 1.53.1 and tikv-jemallocator 0.6.0. Cache those
dependencies before the offline build. The verifier uses 16 codegen units,
ThinLTO, -O, overflow checks and -C llvm-args=-inline-cold-callsite-threshold=250.
It extracts the complete function sections from the saved relocatable objects.
The generated binaries and node are never executed. No operands are placed.

Default mode checks the recorded comparisons against #115. Rebuild mode
also compares the compiler outputs, relocation symbols and exception tables
to the saved records and runs compiler variants. See offline.log for two runs.

## Evidence

* The request poll at 0x16b3dd0 calls the inner destructor at 0x16b466c.
  Its LEA at 0x16b408f addresses vtable 0x640e940. Two RELATIVE
  relocations bind its drop and poll slots to 0x174dad0 and 0x17480e0.
  The intervening size and alignment words (968 and 8) agree with the
  Rust object's table identified by drop and poll symbols. At 0x1748109
  the poll reads state at +0x3c1. At 0x1748125..0x1748148 it loads the
  context at +0x3b8, clears +0x3c0 and moves 32 bytes from +0x20 to +0.
* The destructor uses state 0 to release the unmoved capture at +0x20.
  State 3 drops the exchange at +0x40, then the JSON value at +0x370,
  then the moved bytes at +0. Other states return directly. The shared
  byte release tail jumps through vtable offset +0x20. The unwind path
  releases the JSON value if the exchange drop unwound.
* The same two helpers occur in the poll cleanup at 0x174bce8 and
  0x174bcf9. The JSON helper was independently compared in
  RE-011-i3922-jsonrpc-result-drop. The cleanup GOT entry 0x64df4c0
  resolves to 0x1680cab via R_X86_64_RELATIVE. The PLT edge at
  0x63f0a50 is _Unwind_Resume (readelf -rW and objdump -d).
* The FDE points to LSDA 0x19cd98. All five call-site ranges and
  landing pad offsets agree. Action types and full CFI remain open.


### Timed requests and reads

* At 0x174b5be and 0x174b748 the poll calls the two wrapper destructors.
  Their state bytes at +0xd2 and +0x1b2 correspond to poll accesses at
  0x1748854 and 0x17483eb relative to the enclosing frame.
  In state 3 each drops its Timeout then clears the preceding flag,
  including on unwind. The two Timeout callees at 0x174f7f0 and
  0x174d8d0 were matched by RE-011-i3922-forwarder-response-drops.
* State 0 of the request wrapper releases a boxed future at +0xa0.
  Its deallocation checks the vtable size and alignment and reaches the
  same sdallocx slot (0x64df4a0, pointing to 0x635de30) on both paths.
  State 0 of the read wrapper inspects the to_bytes state at +0x3b.
  State 5 frees the vector, state 4 checks the first Bytes flag, and
  state 3 clears it. LSDA tables 0x19cdbc and 0x19cdd0 each match
  three call ranges and landing pad offsets.
* Both are modeled by one generic async fn. The clock read, floating
  duration, name and flag fit the poll's stores at 0x1749c1c..0x1749cb6
  and 0x174a588..0x174a66f. Metadata meanings and the boxed future's
  output type remain inferred. The sink keeps these fields live.
  This packet claims only the wrappers, excluding the dependency drops.

## Comparison and limits

All 450 bytes outside the 14 four-byte compiler relocation slots agree.
records.json retains the 48 raw difference offsets, seven distinct symbol
destinations, masks and call sites. No literal or jump-table references
occur in these destructors. Exchanging helper symbols fails even though
the masks still match. Each window rejects an opcode flip, truncation
and removal of the first mask.

Default cold inlining leaves an outlined Box cleanup and yields a 155-byte
request destructor. One codegen unit without ThinLTO yields the correct
146-byte read extent but changes the comparison and branch at offsets
92 and 93. The selected flags reproduce the bodies, with original build
settings still unknown.

The async move model uses the real Bytes destructor. An early exit before
the move induces a capture drop flag. Removing the exit yields 172 B.
Shortening the exchange by one word yields 171 B. The exit condition is
a layout hypothesis. The opaque 816-byte exchange and 72-byte payload
model storage and unwind effects only. Their types and implementations,
the byte vtable instances and the send logic are unresolved. Next recover
the timeout branches inside the exchange destructor at 0x174f420.
