# RE-009 #3923 · Which order does slot 48 use for the validator stream?

ABCI, Linux x86-64 node #115, ELF VAs. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d99a5fc8e4. Non-UI, static comparison only.

## Observations

The [slot 48 analysis](../RE-009-i11359-compact-validator-stream/README.md)
binds Exchange +0x37f0 to descriptor 0x64a8700. Its 131-byte visitor
0x3b84a10 calls 0x364cef0 at 0x3b84a4b on the construction path and
0x364d040 at 0x3b84a6e. The latter had no compiled comparison.

FDE 0xdfc444 covers [0x364d040,0x364d0cd). It makes three slices of
one item each. The three descriptor loads occur at 0x364d050, 0x364d061
and 0x364d076. The call at 0x364d0c3 uses 0x41adc70.

| Slot | Receiver offset | Descriptor | Size / alignment | Drop | Visit | Construct |
|---|---:|---|---|---|---|---|
| 0 | 16 | 0x6467a90 | 32 / 8 | 0x36d1230 | 0x3c5d130 | 0x3c4d910 |
| 1 | 0 | 0x6467ab8 | 16 / 8 | none | 0x4514cf0 | 0x45127d0 |
| 2 | 48 | 0x6465430 | 16 / 8 | none | 0x46f4560 | 0x46f4510 |

## Compiled evidence

[stream.rs](stream.rs) uses the existing MIT group implementation.
The verifier follows the actual group symbol in the visitor object.
Keeping one-, two- and three-child specializations visible yielded
the 529-byte helper with out-of-line slot drops. With just the third
specialization the helper was 458 bytes.

| Entry | Raw equal | Equal outside RELA | Placed | Matches / equal-length FDEs |
|---|---:|---:|---:|---:|
| 0x364d040 | 126/141 | 125/125 | 141 | 1/196 |
| 0x41adc70 | 516/529 | 513/513 | 529 | 1/93 |

Only the first window is new. [bodies.bin](bodies.bin) contains the
unplaced functions in table order. [census.json](census.json) retains
the caller context, full function hashes, descriptor slots, unwind
records and relocation fields. The visitor uses PC32 at offsets 19, 36
and 57 and PLT32 at 132. The helper uses PLT32 for three drops to
0x41c70d0 and the unwind stub 0x63f0a50. Each field has width four
and addend -4. Two builds agree. CIE and CFA programs and LSDA agree
except for the unresolved personality binding on the helper.

Swapping the first two children gives a different 141-byte body.
The checker rejects an opcode mutation, changed destinations,
a shortened frame and the optional scalar descriptor in place of the
same-size guard. Rust tests at levels 0 and 3 check visit order by
address, child counts, early error and reuse of a partially filled node.

## Inference and gaps

The child roles follow the earlier static analysis. The optional
scalar and guard are layout models. Rows models only size, alignment
and the presence of a destructor. The descriptor slots are checked by
role and destination, while the leaf implementations and drop bodies
remain opaque in this build. This result covers the visitor and group,
with no claim of complete state hashing, ELF identity or gate change.
Next compare the row map visitor together with its cursor and value visitor.

## Reproduce

Run from the repository root. Versions and compiler options are in
[offline.log](offline.log). Only independently built tests run.

```sh
d=research/work-items/RE-009-node115-abci-stream-visitor
mkdir -p work
sha256sum artifacts/node/115/hl-node
python3 -B research/work-items/RE-009-i11359-compact-validator-stream/check.py
objdump -d -Mintel --start-address=0x364d040 --stop-address=0x364d0cd artifacts/node/115/hl-node
bash "$d/run.sh" > work/stream.log
diff -u "$d/offline.log" work/stream.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Initial generation used run.sh --write, register.sh and make catalogue.
Replay permits consistent changes to compiler-generated symbol hashes.
