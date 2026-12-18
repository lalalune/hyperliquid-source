# RE-012 #3911 | Does the drain call the rebuilt buffered flush?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bb53a6b339 plus the [writer drain](../src/lib.rs), source SHA-256
`4e219a27b7b357dde5b326768f6b30ba5ce24ac9aec9572c9e49465b52ff0430`.
Static ELF virtual addresses only. No new registry entry or gate request.

## Evidence

The call at 0x4771b35 reaches the complete FDE [0x1533e80, 0x1533fda).
The [first build](../records.json) reached a 325-byte function. Using
seven codegen units for report-rows and retaining the address of
drop_in_place for io::Error produces the 346-byte callee at that edge.
The decoder follows the call from the rebuilt drain. An unrelated copy
of the correct size elsewhere in the link would fail this check.

At 0x1533ea3 r15 takes the address of rsp+32. Calls through r12 and
rbp use write and __errno_location. The error path stores the encoded
word at rsp+32 at 0x1533f15. The comparison with four at 0x1533f1e
selects the call to 0x1538380 at 0x1533f26 before retry. The outer
drain uses 0x14c4d00 at 0x4771b49 after a failed flush. Both callees
take an address. The retry interpretation follows the back edge and
the compiled std implementation. No I/O was exercised.

## Comparison and controls

The [two builds](build.sh) change the model in ignored work directories
only. The [checker](check.py) reuses the parent comparison, including
its caller, table, drain and exception checks. It records the complete
linked bytes, masks and destinations in [records.json](records.json).
Only four-byte displacement fields present in .rela.text are masked.

| VA | Extent | Literal equality | Outside fields | LSDA rows |
| --- | ---: | ---: | ---: | ---: |
| 0x47718a0 | 1305 | 1215 | 1205/1205 | 8 |
| 0x476be20 | 332 | 299 | 292/292 | 6 |
| 0x1533e80 | 346 | 300 | 298/298 | 7 |
| 0x1538380 | 209 | 189 | 189/189 | 2 |
| 0x14c4d00 | 209 | 189 | 189/189 | 2 |

Both error rows use a single linked body. The two native extents are
distinct and their actual bytes differ. This link loses their separate
placements. The flush LSDA matches through the filter at 48 bytes.
The error LSDAs match through the call-site table at 14 bytes.
CFI agrees under the parent CIE personality exclusion. Single-bit
mutations at every byte in the three inner rows fail, including each
displacement byte. See [offline.log](offline.log).

The 12 flush fields include the zero-write message, both panic locations,
three dynamic imports and the retry destructor. The slice failure,
guard drop and cleanup panic bodies agree outside their own fields.
Their transitive operands remain open. The sized deallocator is 152
versus 165. The lazy accessor shrinks from the original matching 354
to 36 and the writer drop is 150 versus 213. The original registration
therefore stays in place. The [Foundation comparison](../../RE-001-node115-foundation-liner/)
already owns the shared flush. Next isolate the two error destructors
while preserving both calls and the full accessor.

## Offline replay

Linux x86-64, rustc 1.95.0, parent Cargo.lock, ThinLTO, overflow checks,
two location units and seven report-rows units. From repository root
after the parent replay, run the following commands.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain/flush
bash "$p/build.sh"
python3 -B "$p/check.py" > work/flush-replay.log
diff -u "$p/offline.log" work/flush-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
