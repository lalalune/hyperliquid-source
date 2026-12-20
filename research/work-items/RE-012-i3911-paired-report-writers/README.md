# RE-012 #3911 · Two report writers at four call sites

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ed5d445a3f. Addresses are ELF VAs with exclusive ends.

## Which value follows the label?

The [earlier pair comparison](../RE-012-i3911-clocked-pairs/) followed
the first and last calls below. The clocked functions matched but the
line writers measured 965 bytes each against 947. The same two forms
also occur with different labels and serializer addresses. This packet
reconstructs both and places them separately for each pair of producers.

| Call | Observed text | Clocked function | Line writer | Value serializer |
| --- | --- | --- | --- | --- |
| 0x2424156 | Registering request | 0x2d4e520 | 0x25ec850 | 0x27860c0 |
| 0x2ace421 | closing gossip stream because peer is already connected | 0x2d4e9c0 | 0x25ed7f0 | 0x26a71c0 |
| 0x5a7bde6 | Rpc requester request | 0x4e3d680 | 0x50e3dc0 | 0x4faed00 |
| 0x4fac4c0 | marking node_ip as verified | 0x4e40010 | 0x50e9340 | 0x5a2ff40 |

[Each record](records.json) keeps the producer bytes from the label
load through the call. All four producers pass the address of a pair
in RDX. The slice occupies the first 16 bytes. The other store is a
qword from R13 or RAX for a request, a dword from EAX or EBP for an
address. Each 521-byte function calls its line writer at +0x165.

The diagnostic is a JSON array holding a timestamp and a nested
label/value pair, followed by LF. In the request rows, the instruction
at +0x10f loads a pointer at record offset 32. The value has two fields,
`after_round` and `until_block_hash`. In the IP rows, the instruction
at +0x12a takes the address of offset 32 itself. The serializer emits
an `Ip` field containing a dotted decimal string. The value call in
both forms starts at +0x134. The label identifies a logging attempt.
Whether any request succeeded or an address was verified is unknown.

## Reconstruction and controls

[The Rust types](pairs.rs) model these observations with a borrowed
query and a four-byte IP. The names, source lifetimes and choice of
wrapper are inferred. The build reuses the [query and timestamp
definitions](../RE-008-i3926-query-writers/query.rs) and the locked
[RE-012 workspace](../RE-012-node115-tuple-line-writers/probe/).
It extends temporary Serde 1.0.229 and serde_json 1.0.154 sources.
The [default methods](trait.rs) use ordinary tuples. The [JSON
implementation](tagged.rs) retains the writer borrow through the
label and its separator. It selects a borrowed payload after the
label and before the separator. The inline version projects its value
after the separator. This removes the two nine-byte buffer reloads.
A separate IPv4 consumer and an octet formatter reference keep the
shared formatting routines visible. The temporary build exposes
`format_u8` and adds an inline hint to `Ipv4Addr::serialize`.

[build.py](build.py) uses the query probe's [compiler procedure](../RE-008-i3926-query-writers/build.py).
A single-CPU diagnostic link at inline threshold 410 records positive
inlining decisions. The ordinary link replays just the two original
remarks for `begin_tagged` into the two `put` instances using
[LLVM inline replay](https://github.com/llvm/llvm-project/blob/release/22.x/llvm/lib/Analysis/ReplayInlineAdvisor.cpp).
Both remarks are generated again for each independent build. No target
bytes, addresses or edited IR enter the compilation. These settings
are a reproducible hypothesis about code generation.

| Compiler choice | Query bytes | IPv4 bytes |
| --- | ---: | ---: |
| Default, separate header | 707 | 669 |
| Higher threshold alone | 1,089 | 1,088 |
| Two header decisions | 947 | 947 |

## Comparison

| Full FDE | Raw equal | Outside fields | After placement | Object offset |
| --- | ---: | ---: | ---: | ---: |
| 0x25ec850–0x25ecc03 | 870 | 867/867 | 947/947 | 0 |
| 0x25ed7f0–0x25edba3 | 870 | 867/867 | 947/947 | 947 |
| 0x50e3dc0–0x50e4173 | 876 | 867/867 | 947/947 | 0 |
| 0x50e9340–0x50e96f3 | 877 | 867/867 | 947/947 | 947 |

The [object data](bodies.bin) stores 1,894 bytes once. Two independent
placement maps cover 3,788 disjoint target bytes. The four [new
windows](../../byte-windows/transport-paired-report-writers.json)
belong to the generic foundation writer under the existing ownership
convention. The transport labels supplied the leads. No supporting
function is added again and there is no simultaneous four-copy link.

[The verifier](verify_pairs.py) follows both the fixed-time and clocked
entry points in the tested executable to the same two Rust functions.
Each has 226 instructions, 20 four-byte relocations and six exception
ranges. Each PC32, PLT32 or GOTPCREL operand must start at zero and
have addend −4. The field receives the destination minus its address
minus four. Placement must reproduce the linked test code and then
the node code using the respective destinations. No other byte changes.

Each map also checks the two clocked functions, both serializers, the
382-byte IPv4 and 290-byte octet routines, the query field serializers,
hex and decimal, escapes, append, allocation and selected cleanup paths.
The [log](offline.log) lists 23 checks per map covering 8,354 bytes,
209 fields and 28 exception ranges. Several helpers are shared between
maps. Local definitions retain their object and section identity. The
only merged destinations in each local link are two equal 200-byte
digit tables. Both node copies are compared in full. The verifier
checks literals, GOT slots, imports, location suffixes with line and
column, CIEs, call-frame programs, personalities and exception tables.
The unwind comparison allows four extra trailing DW_CFA_nop bytes for
alignment. Build directory prefixes can differ.

Calls beyond that set, including timestamp formatting, file rotation
and buffer flushing, remain open. These results do not establish an
exhaustive caller census, wire protocol, full ELF identity or gate change.

## Reproduce

Use Linux x86-64, Rust 1.95.0 with LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The release build uses O3,
overflow checks, ThinLTO, PIC for base and PIE for the executable,
line tables and 16 base and eight node codegen units. Upstream sources
retain their licenses.

```sh
p=research/work-items/RE-012-i3911-paired-report-writers
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_NET_OFFLINE=true python3 -B -u "$p/build.py" --repeat --controls
CARGO_NET_OFFLINE=true python3 -B tools/run_tests.py tests --only test_paired_report_writers_115.py
```

The initial build also passed `--write`. Only the [Rust tests](check.rs)
run, using synthetic values and temporary files. Stock and specialized
builds agree on 31,232 query rows (5,445,120 bytes) and 2,048 address
rows (208,016 bytes). They independently check 61 decimal inputs, every
value at each byte position, date rollover, escaped labels, pretty output
and 183 complete or short writes. A second build without the test harness
reproduces the sections and placements. [Python controls](../../../tests/test_paired_report_writers_115.py)
mutate every row byte, both extents, all six attributes of every field
and the producer inputs. They also exchange regions and payloads.
The captured node is read only as data.
