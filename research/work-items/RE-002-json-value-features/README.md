# RE-002 · Which serde_json features explain the reader at 0x15768d0?

Issues #11387 and #3929. Foundation, vendored-crates. Linux x86-64 node
#115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 9a8b13e0d1. Static analysis only. The claim is limited to
one complete function. The registry retains the failed census candidate.

## Reproduce

From a clean repository root on Linux x86-64 with the locked crates cached,
binutils, pyelftools, Capstone and Rust 1.95.0 installed, run the following.
The first two commands after setting p require unused build directories.

```sh
p=research/work-items/RE-002-json-value-features
bash "$p/build.sh" c
bash "$p/build.sh" d
python3 "$p/value.py"
python3 "$p/value.py" --replay
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The Rust root retains a byte-slice parse of Value. Rustc emits a nested
string parse in the library ThinLTO object. No direct from_str root is
added. The seed workspace, allocator ABI, vendored paths and substitutions
are in build.sh. The profile uses opt-level 3 with overflow checks, ThinLTO,
one codegen unit unless specified, path remapping and saved temporaries.
Cargo runs offline and locked with five jobs. No captured or built program
is invoked. The original capture used value.py --write. Normal mode checks
both independent extractions against bodies.bin and records.json. Replay
uses the saved comparisons and the target without Cargo.

## Observations

The node .eh_frame FDE covers [0x15768d0,0x1576a3a). Direct calls at
0x1571e5a, 0x157e04c and 0x157e6d3 in FDEs starting at 0x15714a0,
0x157d160 and 0x157e4d0 reach this start. The second edge closes a cycle
with the call through displacement field +78. Compare the whole 362-byte
STT_FUNC against the node. The primary build uses serde_json 1.0.152,
serde 1.0.229, indexmap 2.15.0, raw_value, preserve_order and
unbounded_depth. Both compilations agree on emitted bytes and records.

| Change from primary | Emitted bytes | Equal fixed bytes |
| --- | ---: | ---: |
| None | 362 | 330/330 |
| Disable unbounded_depth | 362 | 223/330 |
| Disable preserve_order | 308 | extent mismatch |
| Disable raw_value | no from_str in inspected CGU | absent |
| Two codegen units | 365 | extent mismatch |
| serde_json 1.0.154 with foldhash | 362 | 330/330 |
| indexmap 2.5.0 with hashbrown 0.14.5 | 362 | 330/330 |

The three qualifying objects have identical reader bytes, 334/362 raw.
Mask only eight four-byte compiler relocations, PLT32 or GOTPCREL. Removing
the first field, shifting the target by one byte or flipping its first bit
fails qualification. The depth negative first diverges outside relocations
at +67. The qualifying objects also match 40 LSDA bytes and the FDE
instruction stream after trimming terminal zero padding.

## Attribution and gaps

The object symbol, recursive edge and helper types support
serde_json::de::from_str::<Value>. The three local callee sizes disagree.
The Value deserializer at 0x157d160 is 4967 bytes versus 6140 compiled,
with the recursive call displacement at +3821 versus +4467. Field +256
reaches the inferred peek_error at 0x1575390 (102 versus 207). Fields +273
and +317 reach drop(Value) at 0x158ab60 (529 versus 377). The two allocator
references at +295 and +350 resolve through a slot to 0x635de30, cleanup
at +325 to 0x1680cab and unwind at +358 to 0x63f0a50. The records retain
the field names and destinations. No separate vtable or data fields were
observed in the reader. No helper equivalence, unique release, global
codegen setting, private fork identity or acceptance gate is claimed.
Can the 4967-byte recursive callee be recovered by varying retained Value
consumers while preserving this reader?
