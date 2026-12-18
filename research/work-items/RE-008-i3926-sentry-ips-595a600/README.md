# RE-008 #3926 · ValidatorConfig sentry address limit at 0x595a600 and 0x595a500

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component consensus. Static analysis against reference tree 054a74762e.
This resolves the nested MessagePack field reader reached from the
[ValidatorConfig visitor](../RE-008-alt-state-type-decoders/).
No captured binary or probe ran.

## Evidence

At ELF VA 0x4952c32 the caller at 0x4951b60 passes control directly to
0x595a600. The Rust caller's PLT32 field at +4307 names the exact
SentryIps reader symbol. The full .text FDE [0x595a600,0x595a6a1)
has four relocations in its Rust object.

| Field offset | Target | Observation |
| --- | --- | --- |
| 18 | 0x4ba7a80 | Call at 0x595a611, IPv4 vector visitor |
| 111 | 0x937be8 | 37-byte error string, byte-equal in object and target |
| 134 | 0x64df4a0 | RELATIVE slot for 0x635de30, sized free |
| 155 | 0x4891b10 | Construct custom MessagePack error |

At 0x595a616 tags other than 9 take the direct error-copy path.
The unsigned length comparison at 0x595a62c admits lengths 0 through 2.
For those lengths a signed-minimum first word selects the error-string
path at 0x595a694. Otherwise the reader returns the three vector words
under tag 9. Length 3 or more selects the literal at 0x937be8 and
releases nonzero capacity with a byte count of four times the capacity.
The compiled type and element width support IPv4 addresses. The scope
is the field once present, excluding the enclosing missing-field policy.

## Compiled comparison

The locked MIT [state harness](../RE-008-alt-state-type-decoders/harness/state/l/src/fam.rs)
already models this limit using TryFrom. The replay follows actual symbol
references from that model. [bodies.bin](bodies.bin) archives the unmodified
161-byte reader followed by the 251-byte scalar STT_FUNC. [census.json](census.json) and [offline.log](offline.log)
record field offsets, raw differences, frame checks and controls.

| FDE | Role | Raw equal | Outside fields | LSDA sites |
| --- | --- | ---: | ---: | ---: |
| 0x595a600..0x595a6a1 | SentryIps | 146/161 | 145/145 | 0 |
| 0x595a500..0x595a5fb | Scalar specialization | 222/251 | 219/219 | 0 |
| 0x4951b60..0x49538c4 | ValidatorConfig | 7224/7524 | 7208/7208 | 18 |
| 0x4ba7a80..0x4ba8258 | Vector visitor | 1867/2008 | 1860/1860 | 9 |
| 0x4891b10..0x4891b8a | Custom error | 106/122 | 106/106 | 0 |

Only the first two rows are registered here. The object and target unwind
records agree for each row. For the reader the four masks are PLT32,
PC32, GOTPCREL and PLT32 with width four and addend -4. Placement at
the observed destinations predicts the entire body. Each byte's low bit
is flipped separately. Operand validation rejects changes inside fields
and raw comparison rejects the others. Both one-byte extent changes fail.

The [batch 32](../RE-008-node115-consensus-identity-batch-32/) reader
at 0x2cb1e00 has the same length but sets up the literal pointer and
length in reverse instruction order. The U8Deserializer candidate for
0x595a500..0x595a5fb measures 159 versus 251 bytes. It calls visit_u8
out of line. This is the negative control from the full harness.

## Scalar specialization

In [0x480e170,0x480e41e), the code at 0x480e3a8 zero extends a byte
from [r12] into esi and passes rsp+32 in rdi. The call at 0x480e3b2
enters 0x595a500. The caller then tests the result tag against 9.
The [scalar build](scalar.sh) uses the same SentryIps definition,
allocator, serde and rmp-serde libraries as the reader. Three function
pointers retain the U8Deserializer and both Error::custom signatures.
ThinLTO with two codegen units and inline threshold 75 inlines the
visitor through invalid_type while preserving the custom calls.
These options reproduce the observed code. Original build flags are unknown.

| Field offset | Target | Observation |
| --- | --- | --- |
| 37 | 0x64b2490 | VecVisitor<Ipv4Addr> Expected vtable |
| 59 | 0x64dfed0 | Unexpected Display slot to 0x5c4f380 |
| 81 | 0x57a6f70 | Display for a reference to dyn Expected |
| 93 | 0x44f07a | 30 bytes of invalid-type format data |
| 108 | 0x4892290 | Error::custom with fmt::Arguments |
| 201 | 0x937be8 | Same sentry limit string |
| 224 | 0x64df4a0 | Sized free |
| 245 | 0x4891b10 | Error::custom with string slice |

The 32-byte vtable has zero drop and size words, alignment one and
one pointer at +24. Its absolute object relocation identifies the
visitor method. The ELF RELATIVE slot resolves to 0x5941d10, which
formats the ten bytes at 0x937cd5, "a sequence". Replay checks this
25-byte helper outside one PC32 field and compares the 16-byte display
shim raw, including their frame information. Neither gets new credit.

The observed input is packaged as an unsigned integer for the
invalid-type error. The presence of vector handling after the custom
call does not establish a reachable scalar success case. The scalar
mask contains four PC32, two GOTPCREL and two PLT32 fields, all four
bytes wide with addend -4. The replay checks all destinations and
rejects each one-bit mutation as for the reader.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12 and pyelftools 0.33. Use fresh target directories. The original
capture used --record. The harness uses the pinned vendored dependencies,
release ThinLTO, checked overflow, v0 mangling, saved objects and linker=true.

```sh
set -eu
p=research/work-items/RE-008-i3926-sentry-ips-595a600
h=research/work-items/RE-008-alt-state-type-decoders
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/sentry-ips-595a600-$n
    bash "$h/build.sh" state "$d" --features full
    bash "$p/scalar.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x595a500 --stop-address=0x595a6a1 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x480e3a8 --stop-address=0x480e3c0 artifacts/node/115/hl-node
```

## Remaining gaps

The two larger supporting rows are compared outside object fields with
the relevant call edges checked. Other destinations inside those rows,
transitive helpers, final linkage, runtime configuration and whole-ELF
identity remain open. No gate change. The scalar build has 157 versus 154 bytes for
the fmt::Arguments custom function and 107 versus 122 for the string
custom function. The separate full state build matches both custom helpers outside
their fields, including 138/138 bytes for fmt::Arguments. It also
matches 593/593 bytes outside the 28 fields of the 705-byte Unexpected
formatter at 0x5c4f380. Replay checks their unwind records. These
additional comparisons establish no new windows. The scalar caller's
full body, internal formatter destinations and final linker choices
remain outside this comparison.
