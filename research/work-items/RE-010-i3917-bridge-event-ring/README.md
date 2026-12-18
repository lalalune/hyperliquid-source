# RE-010 #3917 · Collect deposit event rows during promotion

Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. Addresses are ELF VAs. Baseline e8398345f8 with
[the entry comparisons](../RE-010-i3917-bridge-deposit-entries/)
and the [outstanding vote builds](../RE-010-i3917-bridge-outstanding-counts/).
The bounded question is which code moves 136-byte event rows from
the compact deque into a vector when promoting the deposit map.

## Observations

| Caller FDE | Call | Destination | Interpretation |
| --- | --- | --- | --- |
| 0x368d380 | 0x368dc87 | 0x3cc6eb0 | Deposit event entry |
| 0x3cc6eb0 | 0x3cc7051 | 0x3895fa0 | Collect into BTreeMap |
| 0x3895fa0 | 0x3895fcc | 0x3daf460 | Collect into Vec |
| 0x3daf460 | 0x3daf851 | 0x3d8cbe0 | Drop deque iterator |

The node checks the count against 0xf0f0f0f0f0f0f0 at 0x3daf483.
The first copy loop at 0x3daf580 passes 136 to memcpy and advances
by 136. The second half includes the remainder loop at 0x3daf620
and four copies per iteration at 0x3daf680. See [records.json](records.json)
for the decoded call paths, link fields, hashes and raw differences.

| Complete FDE | Probe bytes | Raw equal | Equal outside RELA | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x3daf460..0x3daf864 | 1028 | 970 | 968 | 15 |
| 0x3d8cbe0..0x3d8ccb9 | 217 | 189 | 189 | 7 |

The probe uses the same event and record types as the entry experiment.
The default probe emits 718 bytes for the first function. Two codegen
units alone produced 904 in exploration. At two units with LLVM's
inlining threshold set to 500, the wrapper calls an outlined add_all.
Its first BTreeMap collection reaches the selected vector conversion.
Both the successful and default builds select by calls from the deposit
tracker. Codegen settings are experiments and do not identify release flags.

The three copy references reach the memcpy slot 0x64df508. The other
GOT targets are checked for their FDE and probe symbol. Both unwind
calls resolve through PLT jump slots to _Unwind_Resume. Two calls in
the conversion use section-relative .text addends to reach event vector
and deque iterator drops. All other addends are -4. Each four-byte
field comes from the linked probe's .rela.text. No operand is replaced.

## Exception handling

The two LSDA spans to the next distinct LSDA start are identical,
including any alignment padding. They are 52 and 32 bytes in table order.
The verifier compares each complete 84-byte FDE except the CIE distance
at offset 4, initial PC at 8 and LSDA displacement at 17. Each of those
four-byte fields must resolve to the corresponding parsed address.
The 32-byte zPLR CIE differs only in the indirect personality displacement
at offset 19. The node slot 0x64efa28 resolves to the registered
rust_eh_personality at 0x5cad7b0. The probe slot resolves to its named
symbol. Both sets of raw records are retained. The verifier rejects a
changed exception byte, FDE instruction and CIE instruction for each
comparison. The personality implementation itself is outside this test.

## Dependency attribution

Eight rust-alloc and three rust-core windows cover 6232 bytes.
5857 bytes are raw equal and all 5824 outside the 102 fields agree.
[coverage.py](coverage.py) verifies these records against both body
files and the owning shards. Ten windows reference the earlier builds
and their original records. The new build contributes 0x3daf460.
The earlier packet's physical function count includes its own controls
and repeated layouts. No additional registration is made for 0x3d8cbe0,
the already registered cleanup, or for the identical layouts and
destinations at 0x3d8adb0 and 0x3dd7f00. The representatives are
0x4531700 and 0x3dc7f10. No first-party bridge credit or gate change.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 (59807616e) run

```sh
p=research/work-items/RE-010-i3917-bridge-event-ring
python3 -B research/work-items/RE-010-i3917-bridge-deposit-entries/check.py
python3 -B "$p/rebuild.py"
python3 -B "$p/coverage.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

The locked offline ThinLTO builds retain link relocations at opt-level
3 with overflow checks. Only independently authored tests run.
[Offline results](offline.log) include two clean comparisons, default
extent controls, all 1245 single-byte source flips, 22 field omissions,
22 redirected targets and both truncations. The first comparison
command also tests the split ring and the 31/32 and 63/64 transitions.

## Remaining gaps

At threshold 500, the slice drop reached at 0x4531f20 is 1058 bytes
against 311, and the vector drop at 0x3d8be20 is 106 against 100.
The earlier default probe reproduces the 311-byte slice drop. The
allocator is a stand-in. The linked image, data layout outside these
operands, transitive callees and vtables remain open.
Next isolate why the tracker at 0x368d380 stages both optional signer
payloads in one temporary before inserting the deposit vote.
