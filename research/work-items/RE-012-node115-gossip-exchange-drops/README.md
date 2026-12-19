# RE-012 #3927 | How far does gossip cancellation reach into a TCP exchange?

Node-runtime. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `a9c635cb0c` with the [nested timeout packet](../RE-012-node115-nested-timeout-drops/)
from this lane. ELF VAs throughout, ends exclusive. This comparison
replaces the 129-byte opaque Work destructor in that experiment with
a connect, frame write and frame read using the repository's net-utils
crate. It follows two additional callers from set C of the
[node-runtime inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv).

## Evidence

The poll at 0x5a82670 calls 0x5a3da50 at 0x5a8499c and 0x5a44390
at 0x5a84a17 and 0x5a84a2d. [The records](census.json) retain the
call instructions, poll FDE and hash, full compared target bytes, object
symbols, RELA fields, target edges, CFI and exception tables. FDE bounds
are checked against the authenticated ELF and STT_FUNC against the
complete input section. The two additional wrappers have these tags
and argument offsets in their respective frames.

| Start | Outer guards, all 3 | Middle, inner tags | Operation at tag 0 | Timeout when both 3 | Clear on return and unwind |
| --- | --- | --- | --- | --- | --- |
| 0x5a3da50 | dc0 db8 | db0 daa | 78 or 4d8 | 910 | da9 |
| 0x5a44390 | de0 dd0 dc8 | dc0 dba | 88 or 4e8 | 920 | db9 |

All offsets are hex. Both operation releases tail-jump to 0x5a41000.
The timeout releases call 0x5a44990, which itself calls 0x5a41000
at argument +0x70. One more await plus a retained word accounts for
the change in layout between the two wrapper models.

### Exchange and dependencies

The 455-byte operation bodies at 0x2a9d0a0 and 0x5a41000 have the
same state dispatch at +0xc8. Tag 3 tests +0x2f8, drops a pending
dial at +0x118 and releases storage at +0xf8 without dropping a stream.
Tags 4 and 5 end by dropping the stream at +0x30. Tag 4 tests +0x420
before releasing the frame at +0xe0, with a nested +0x408 test for
the write at +0x120. A suspended read (+0x361 equals 3) dispatches on
+0x160. State 3 calls the header deadline at +0x168. State 5 calls
the payload deadline at +0x1a0 and releases the +0x178 allocation,
clearing +0x161 even on unwind. The names describe the Rust model.

| Compiled role | First placement | Gossip placement | Length |
| --- | --- | --- | ---: |
| Write body | 0x2ac5520 | 0x5a59590 | 160 |
| Chunk deadline | 0x2aaa460 | 0x5a47700 | 141 |
| Stream | 0x2ab9750 | 0x5a50650 | 184 |
| Exchange | 0x2a9d0a0 | 0x5a41000 | 455 |
| Header deadline | 0x2aaa0e0 | 0x5a47120 | 141 |
| Payload deadline | 0x2aa8ca0 | 0x5a462f0 | 141 |
| Timeout | 0x2aa3f90 | 0x5a44990 | 124 |
| Sleep cleanup | 0x2a9e950 | 0x5a423a0 | 96 |
| Scheduler handle | 0x2ab7550 | 0x5a4f0e0 | 43 |

The stream drops each reference the close import twice at slot
0x64dfe78 (GLOB_DAT), including the exceptional path. The code also
binds PollEvented, registration, traffic and compression cleanup by
role in each placement. Their bodies remain open here.

The same objects supply all three previously matched wrappers at each
placement. The 96-byte section in this ThinLTO build has a Timeout
specialization symbol. Its placement follows the relocation at +106
in the 124-byte destructor. This is a code shape match. The original
symbol and compiler folding decisions remain unknown. All Arc, panic
and sized-free slots are checked against ELF RELATIVE destinations.
The resume edge binds to 0x63f0a50. The helper implementations at
these slots and PLT, dynamic waker dispatch, original poll semantics,
metadata and data layouts beyond accessed fields remain open.

### Results and controls

Two fresh builds agree on 26 distinct complete FDEs covering 3,746
bytes. 3,179 bytes agree raw, all 3,050 fixed bytes agree and all
174 four-byte PLT32 or GOTPCREL fields (addend -4) reconstruct the
corresponding target operands at observed placements. Decoded CFI and
656 LSDA bytes agree. CIE and final link identity remain open.
[bodies.bin](bodies.bin) stores each section once for both placements.
Only 0x5a3da50 and 0x5a44390 add registry windows, 216/238 raw and
206/206 fixed. The exchange pair stays supplemental. The
[ownership scan](../RE-001-node115-function-owners/) lists both starts
as unknown, with mixed callers including 0x5a3c2b0 and 0x5a4a380
for 0x5a41000. No gate or inventory change.

The checker rejects one low-bit flip per object byte, shifted destinations,
short and long extents, swapped header/payload targets, and substituting
the other exchange in either gossip wrapper. Increasing a saved read value
from 9 to 17 bytes leaves the exchange length unchanged and moves the
+0x361 test by eight bytes. Only byte +39 decimal changes. This is a
counterexample to matching by size or caller shape alone.

A first direct Stream probe gave 507 bytes. Moving frame ownership inside
its awaited block and preserving read state were important to the final
build. The stack data and dial context in [main.rs](src/main.rs) are
stand-ins. The probe retains future pointers and never polls a socket.
The source does not implement the original protocol. The raw unequal
bodies in census.json include the following gaps, with no credit.
The writer and stream rows describe the one-unit control. Both match in
the eight-unit build above. All other rows use the eight-unit build.

| Role | Object | Target |
| --- | ---: | ---: |
| Optional timer | 210 | 136 both |
| Dial | 176 | 288 and 283 |
| Write | 155 | 160 both |
| Stream | 129 | 184 both |
| Third exchange 0x2c8a330 | 455 | 711 |

The earlier smaller build matched the optional timer. This combined
build loses that match. At 0x2c8a330 the tag-3 branch tests +0x202
inside the operation and the tag-4 branch calls 0x2ca5820 at +0xf8.
Next compare the dial specialization against 0x2aaece0 and test
whether the clock and retry cleanup can be reproduced together.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The locked offline
[build](build.sh) uses ThinLTO, overflow checks, 24 net-utils units
and eight driver units (unit 0, metadata xunits8). The one-unit control
comes first. It emits a 155-byte writer using a signed test in place of
the target negation and overflow branch, and a 129-byte stream drop. The manifest uses vendored paths from net-utils
and the allocator patches from the [alert probe](../RE-012-i3911-b-rpc-alert/).
Static analysis only. Neither the probe nor the captured node is run.

```sh
p=research/work-items/RE-012-node115-gossip-exchange-drops
bash "$p/build.sh" work/xa83
bash "$p/build.sh" work/xbld83
for opt in '' -O; do
    python3 -B $opt "$p/census.py" work/xa83 work/xbld83 >work/replay-x83
    cmp "$p/offline.log" work/replay-x83
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m pytest -q tests/test_node_runtime_function_inventory_115.py tests/test_register_census_delta.py
```

[Offline results](offline.log) include raw counts and both evidence hashes.
Regeneration adds `--write` to the census command. To register, run
`python3 -B "$p/register.py"` and `make catalogue`.
