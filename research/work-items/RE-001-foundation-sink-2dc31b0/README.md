# RE-001 #3906 foundation — separate the 200-byte snapshot cleanup at 0x2dc31b0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8c8c7668f2. Static, partial. One additional insert FDE
compared with its own compiled instance. No gate or helper credit.

## Why this instance

[The original insert study](../RE-001-foundation-insert-2dc2a60/README.md)
left this FDE unregistered because its object code and the other
insert's object code agree despite nine different linked fields.
Can we distinguish the layouts by following the actual cleanup edges
through the intermediate 952-byte destructors? Both inserts were
compiled in one program with separate Rust types. The check follows
each reference from the insert's own relocation table into the local
object containing the destructor, then through three edges to a vector
destructor. This resolves an ambiguity in the two source assignments.
The earlier registration of 0x2dc2a60 is unchanged.

## Evidence

All addresses are ELF VAs. The insert at [0x2dc31b0,0x2dc3900),
FDE 0x11a5188, LSDA 0x28206c, has direct calls from 0x22b7033
and 0x22b7873 in FDEs starting at 0x22b6cd0 and 0x22b7510.
Both bounds Locations refer to base/src/l1_map/entry.rs at 64:17.
See RE-009-node115-snapshot-optional-bundle for the second caller.
There are 1,773 raw-equal bytes of 1,872. All 1,772 bytes outside
25 four-byte relocation fields agree. The copy registry already covers this extent.
The stand-in models a String key and a 72-byte enum with two or three
vectors. Original nominal types remain unresolved.

| Insert | First cleanup | Vector drop | Element stride | Raw | Outside fields |
| --- | --- | --- | ---: | ---: | ---: |
| 0x2dc31b0 | 0x2dd80f0 | 0x2ddb800..0x2ddb8ca | 200 | 178/202 | 178/178 |
| 0x2dc2a60 | 0x2dd7600 | 0x2ddb3a0..0x2ddb46a | 208 | 178/202 | 178/178 |

The three call operands at +0x30b, +0x317 and +0x39e of each first
cleanup share the same object symbol and target. In each vector drop
the tag at offset zero selects a nested record at +8 or +32. The
two calls to 0x230af10 are at +0x2e and +0x8b. Normal and exceptional
walks add the element stride, and both frees scale capacity by that
stride. Swapping implementations fails at exactly four unmasked bytes
(+0x27, +0x51, +0x87, +0xad). Thus the first path requires 200 in
both walks and both free sizes even though the insert alone cannot
distinguish them.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0, Python
3.12.3, Capstone 5.0.7 and pyelftools 0.33. Use fresh output directories.
The MIT probe uses rustc directly with the predecessor's build flags and
ThinLTO. Never execute the linked programs.

```sh
p=research/work-items/RE-001-foundation-sink-2dc31b0
b=research/work-items/RE-001-foundation-insert-2dc2a60
bash "$b/build.sh" work/sink1
bash "$b/build.sh" work/sink2
python3 -B "$p/census.py" work/sink1 work/sink2 >work/sink.log
cmp "$p/offline.log" work/sink.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check_copy.py"
python3 tools/byte_window_overlaps.py
for r in 2dc31b0:2dc3900 2dd80f0:2dd84a8 2ddb800:2ddb8ca 2ddb3a0:2ddb46a; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} artifacts/node/115/hl-node
done
```

The replay first requires exact reproduction of the earlier qualified.log,
including caller checks, CFI, LSDA, both intermediate drops for each
insert, rejection of exchanged bindings, short and extended inputs and
bit flips. It then verifies both nested drops in both builds. Each of
six RELAs per vector body has addend -4 and a decoded call or tail jump
operand. Direct calls, GOT slots and the resume stub are checked separately.
The CFI instruction suffixes agree modulo trailing zero padding and
the LSDA bytes agree. Both extent changes and all 202 single-byte
mutations fail per drop. census.json has the insert symbols and target
bindings and the nested comparisons. offline.log retains raw results.

Regenerate with census.py --write. Commit e581b217f3 already registers
node115-dcopy-2dc31b0 from the 208-byte layout. check_copy.py confirms
the same body, mask and target bindings and prints all nine address changes.
The independent 200-byte instance disambiguates the cleanup with no
additional registry credit. The second cleanup's nested path, recursive record
identity, further calls, data and final ELF placement are open. Next
check the vector reached from 0x2428930 against the same stride.
