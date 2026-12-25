# RE-001 #3906 · Collecting the three oracle kind rows into L1Map

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3074ed2893. Can the [oracle row producer](../RE-007-node115-oracle-kind-rows/)
also reproduce the complete enclosing collection at 0x3bcb6c0 when combined
with the [vote map conversion](../RE-001-vote-map-3bcbb10/lib.rs)?

## Observations

Decoding from 0x38b3f90 reaches the direct call e8 36 74 31 00 at
0x38b4285. Its destination has FDE 0x1240b04 spanning
[0x3bcb6c0, 0x3bcb806). The call at 0x3bcb6e3 produces the vector.
The count tests at 0x3bcb6fc and 0x3bcb7a2 select no sort below two
rows, insertion sort through 20 and indirect sort from 21. The call
at 0x3bcb70b precedes the inclusive 64-row cutoff at 0x3bcb71f.
Both tree construction and cleanup multiply by 56.

Two 16-unit builds give the same 326-byte STT_FUNC. 298 bytes agree
raw and all 294 outside the eight four-byte PLT32/GOTPCREL operands
agree. Every operand is an actual object relocation with addend -4.
The call destinations include sort via 0x64e9278 to 0x36f2c30, cleanup
via 0x64df4a0 to 0x635de30 and unwind via the PLT at 0x63f0a50.
The FDEs are 52 and 48 bytes respectively. CFI agrees after accounting
for placed references and trailing padding. The 36 bytes of LSDA at
0x2f636c match exactly.

## Interpretation and limits

[build.sh](build.sh) combines the existing MIT probes in a fresh
directory. The ordered key supplies a tag, id and kind. The iterator
produces three distinct keys with unset payloads. The model sorts by
key, swaps on equality to keep the later row, then packs the result
in a shrunk deque or a tree. The three-row input alone cannot exercise
duplicates, long sorts or the tree path. Payload types and domain names
remain inferred.

The 685-byte vector producer at 0x3db4e40, 442-byte deduplication at
0x3d9b0c0 and 391-byte tree conversion at 0x388bf90 agree outside
their own fields. Shrink at 0x4564770 gives 336 vs 327 bytes, insertion
at 0x436d300 gives 533 vs 596 and indirect sort gives 247 vs 239
(compiled vs target). No helper or caller credit. Deeper bindings, data,
vtables and linked placement remain open. No identity gate change.

## Controls and replay

Four and eight units yield 316 and 477 bytes respectively. The checker
rejects shifted, short and long windows, a bit change at every byte
and a displacement redirecting the sort slot to its contents.
[census.json](census.json) includes raw target and control bodies,
source hash, relocation symbols, destinations, helper comparisons and
unwind records. [bodies.bin](bodies.bin) is the unlinked Rust body.
[offline.log](offline.log) records the compiler, inputs and two replays.

From the repository root on Linux x86-64 with fresh output names, run

```sh
p=research/work-items/RE-001-oracle-map-3bcb6c0
bash "$p/build.sh" ora89a
bash "$p/build.sh" ora89b
rustc +1.95.0 -Vv
sha256sum "$p"/{build.sh,census.py} research/work-items/RE-001-vote-map-3bcbb10/{lib.rs,driver.rs} research/work-items/RE-007-node115-oracle-kind-rows/harness/src/kinds.rs research/work-items/RE-001-parallel-map-3c6d480/census.py research/work-items/RE-001-node115-l1map-sampler/jem.rs
python3 -B "$p/census.py" work/ora89a work/ora89b
objdump -d -Mintel --start-address=0x3bcb6c0 --stop-address=0x3bcb806 artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial generation only, append `--write` to the census command,
run `python3 -B "$p/register.py"` once on the unregistered tree and
regenerate with `make catalogue`.
