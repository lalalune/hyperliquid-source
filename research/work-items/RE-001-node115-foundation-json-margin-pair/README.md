# RE-001 #3906 · Margin-table JSON tuple and the cleanup argument

Foundation / vendored serde_json, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 669267a1a0. Can the [existing margin model](../RE-001-node115-foundation-margin-table-rows)
reproduce the sequence path, including which part of the pair is dropped?

## Observations

One complete .text FDE at [0x3f78ce0,0x3f790ef), ELF virtual addresses.
Dispatcher 0x3caac10 calls 0x3778e00 and 0x375da20. The first visitor
calls the tuple seed at 0x3778ece. The seed reads the nonzero ID
via 0x3ef32a0, calls 0x40ff620 at 0x3f78f1c and uses GOT slot
0x64e4ce8 at 0x3f78f8d. The second visitor calls 0x3f4a540 at
0x375db18. Its operands at +0x94 and +0xca reach that same reader
and conversion slot. The slot resolves to 0x3896d80. See the
[snapshot conversion](../RE-007-node115-margin-table-snapshot-load).

The two visitors share all 13 subsequent destinations including growth
slot 0x64e6698, collector 0x3cb6450, duplicate-key literal 0x79dce8
and cleanup calls 0x36de940 and 0x36d22b0. The short-tuple vtable at
0x647cdd0 links to 0x38db600 and the literal at 0x7a0390.

## Implementation and comparison

[margin.rs](margin.rs) adapts the EVM user tuple probe with MarginTableId,
MarginTable and two auxiliary unit-keyed map readers of the table and
its vector. Both callers qualify in this build (597/649 and 573/630 raw)
and the map value seed qualifies at 223/242. Their relocation symbols
select the same compiled wire reader and conversion as the tuple.
The nonzero reader qualifies at 376/419. These are controls only.

Omitting the two auxiliary readers yields a 1039-byte seed with
921 raw bytes equal. The single unmasked difference at +0x315 changes
the instruction at +0x311 from the target's lea rdi,[rsp+0x18] to
lea rdi,[rsp+0x10]. The relocation at +0x31a then names the tuple
drop. With the auxiliary readers the compiler passes the table eight
bytes into the tuple and calls its drop. This distinguishes the live
value at failure. The auxiliary readers are compilation context only.

Two clean builds agree on all 16 local post-ThinLTO objects. One
STT_FUNC qualifies, 922/1039 raw and 919/919 outside 30 PC32, PLT32
and GOTPCREL four-byte fields with addend -4. [census.json](census.json)
records hashes, symbols, destinations and LSDA. The replay checks
the CIE and FDE excluding personality, CIE reference, initial PC and
LSDA pointer, with separate personality slot and exception data checks.
Opcode corruption and a one-byte shift fail qualification. Mutating
any displacement passes masking and fails the independent binding list.
[offline.log](offline.log) retains raw calls, helper results and the
control bytes.

The table drop itself misses at 74/203 bytes, Result cleanup at
200/326, wire reader at 3758/3756 and peek_error at 207/102.
The read.rs location differs at 597 versus 570, column 9.
Conversion implementation, nested helpers, data placement, source
identity and final linkage remain open. No gate change. Next compare
the tree iterator cleanup at 0x39077c0 shared by 0x3f400d0 and 0x3f2eef0.

## Reproduce

Repository root, fresh output paths, Linux x86-64. The prior packet
supplies the locked offline dependencies. rustc 1.95.0, ThinLTO, 16
units, opt-level 3, overflow checks, v0 symbols. Python 3.12 with
assertions, Capstone 5, pyelftools and GNU c++filt. Static only.

```bash
m=research/work-items/RE-001-node115-foundation-margin-table-rows
v=research/work-items/RE-001-node115-foundation-json-margin-pair
for i in a b; do
  bash "$m/build.sh" work/mtdeps74$i
  bash "$v/build.sh" work/marg74$i work/mtdeps74$i
done
bash "$v/build.sh" work/marg74c work/mtdeps74a control
python3 -B "$v/rebuild.py" work/marg74{a,b,c} >work/mtcap74.log
cmp "$v/offline.log" work/mtcap74.log
(cd "$v" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$v" --verify
```

Initial capture uses rebuild.py --write, census.py --register and make catalogue.
