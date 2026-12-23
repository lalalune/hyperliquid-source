# RE-009 #3923 | How does the JSON loader restore AbciStateDe?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Reference 20fb72a422. Static analysis only. No gate change.

## Observations

The [loader slices](../RE-009-abci-state-read-115/) show the JSON call at
0x422e62e in 0x422e410. The following comparisons cover the complete callee
and the outer reader it calls at 0x3ef18fa.

| FDE | Allocation | Raw bytes equal | Equal outside RELA fields | Fields |
| --- | --- | ---: | ---: | ---: |
| [0x3ef18b0,0x3ef1a20) | vendored serde_json under ABCI | 334/368 | 328/328 | 10 |
| [0x404c260,0x404cb22) | ABCI state visitor in deserialize_struct | 1942/2242 | 1934/1934 | 77 |

The first function initializes the deserializer, calls the reader and
checks for a trailing non-whitespace byte. At 0x3ef19a7 that case calls
0x3ef1a90 with error code 22. The successful state is dropped through
0x3f22170 and its 0x27a8-byte allocation released through slot 0x64df4a0.
The entry is shared library logic. The second body contains the state-specific
visitor, as in the [binary specialization](../RE-009-node115-abci-inventory-v2/)
at 0x3266520. Its 0x64806c0 vtable has a method at 0x3c4d7b0 loading
`struct AbciStateDe`. The length error argument at 0x647b670 points to
`struct AbciStateDe with 1 element`. The two error paths use `exchange`
at 0x458fc8, with missing and duplicate field templates at 0x4325c4
and 0x43351a. Both array and object routes call 0x40908e0, at 0x404c5d8
and 0x404c4d6 respectively. Both test a 32-bit word at result offset
zero against 2 and handle a 10152-byte allocation on success.

## Inferred Rust layout and negative controls

[state.rs](state.rs) supplies one boxed field to Serde derive. Its payload
models the observed size, alignment, discriminant niche and a destructor
that may unwind. The synthetic fields keep the inner reader and drop out
of line. They are layout stand-ins. Their names, types and ordering make
no claim about the inner Exchange schema. The probe extends the locked
[P05 JSON harness](../RE-001-node115-vendored-p05-json-access/harness/)
in a fresh directory. Existing licenses apply.

Substituting Vec for each map keeps the size but introduces capacity
niches and changes the cleanup code. This gives 341 and 2165 bytes,
respectively. A scratch probe with one map followed by fifteen vectors
matched the wrapper but yielded 2246 bytes for the visitor. That
visitor tested a capacity at +32 instead of the leading 32-bit word.

[verify_restore.py](verify_restore.py) selects from_trait by its
allocation and drop symbol, then follows the compiler relocation to
the state reader. Only actual four-byte PC32, PLT32 and GOTPCREL
fields with addend -4 are excluded. Each matches a decoded operand.
The checker changes each fixed byte, each operand and both extent
boundaries separately. It compares all same-length FDEs and credits
only the two called intervals. CIE and FDE comparison places the code,
CIE, personality and exception-table references. LSDA bytes are compared
as emitted. No application or captured code runs.

## Replay

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone 5.0.7,
GNU objdump 2.42. Cargo release, overflow checks, ThinLTO, feature second,
-C save-temps, four jobs. Use two empty build destinations.

```sh
p=research/work-items/RE-009-i3923-abci-json-restore
for pair in 422e610:422e650 3ef18b0:3ef1a20 404c260:404cb22 3f22170:3f22210 63f0a50:63f0a60
do
  objdump -d -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} artifacts/node/115/hl-node
done
python3 -B "$p/rebuild.py" work/restore-a
python3 -B "$p/rebuild.py" work/restore-b
python3 -B "$p/verify_restore.py" work/restore-a work/restore-b >work/restore.log
cmp "$p/offline.log" work/restore.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append --save only for first capture. To register on an unregistered
base run `bash "$p/register.sh"` then `make catalogue`.

## Results and limits

[bodies.bin](bodies.bin) concatenates the two whole STT_FUNCs in table order.
[census.json](census.json) retains native bytes, masks, resolved operands,
controls, data and unwind records. [offline.log](offline.log) records the
two-build replay. Of the 66 FDEs of size 368, 0x1d74270 also matches the
wrapper outside relocation fields. It receives no credit here. Only
0x404c260 matches among the five 2242-byte FDEs.

Of 18 distinct helper targets with corresponding definitions in these probe
objects, 14 match outside relocations. The stand-in payload reader at
0x40908e0 measures 28332 versus 13747 bytes. The two payload drops
0x3f22170 and 0x3cf1010 measure 3473 versus 3627 each in this build.
See the [owner drop probe](../RE-002-node115-perpdex-owner-drop/) for
separate layout evidence. The peek_error candidate for 0x3ef1a90 is
207 versus 102. No helper credit is requested. Calls through the memcpy
slot and the unwind PLT are bound to dynamic imports. Other helper names
are inferred from source relocations at identical instruction offsets.

For panic Locations, only source path suffixes and line/column pairs
are compared. Build prefixes differ. Both de.rs positions agree, but
read.rs at 0x647dd08 is 597:9 in the probe versus 570:9 in #115.
The 0x647b348 vtable has matching header and a method pointer to
0x5c4f180. That method's body is unchecked. The 0x64806c0 method
matches including its string reference. No full vtable, transitive call,
allocator, link or whole-ELF identity follows. Can the nested 0x40908e0
reader be rebuilt using the independently measured payload field order?
