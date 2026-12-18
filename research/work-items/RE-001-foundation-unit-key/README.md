# RE-001 #3906 · Which caller selects the second Result cleanup?

Foundation allocation, vendored serde_json dependency. Linux x86-64
hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 57596e994f. Only static parsing and offline compilation.

## Observations

The E8 at 0x27d5857 reaches 0x1dc94b0..0x1dc9876, a complete 966-byte
.text FDE. The call is an incoming reference only. Addresses are ELF VAs
with exclusive ends. Subtract 0x1000 for .text file offsets. At 0x1dc95f9
the reader calls 0x1e3e7c0 and tests RAX for zero. At 0x1dc965f it calls
the [UniqueKeyState reader](../RE-001-foundation-key-json/) at 0x1f38bd0.
The two 272-byte copies at 0x1dc96eb and 0x1dc970e bracket end_seq.
At 0x1dc978d it calls 0x1da58e0. Both exceptional calls at 0x1dc9851
and 0x1dc9863 go to 0x1daa3e0.

## Implementation and comparison

[stage.py](stage.py) changes only the enclosing tracker key from Hash32
to unit in the preceding probe. The first deserialize call now names
deserialize_unit. The 1166-byte Hash32 control misses the target extent.
With unit, two clean builds agree in the entire post-ThinLTO object.
The SeqAccess::next_element_seed instance for the tuple of unit and
UniqueKeyState matches 839/966 bytes raw and 834/834 outside 33 fields.
The exact masked ranges are four-byte PC32, PLT32 and GOTPCREL operands
with addend -4. [census.json](census.json) records their offsets, observed
destinations and symbols. CFI instructions and the 64-byte LSDA agree.

This also distinguishes the two 86-byte cleanup FDEs with the same
absolute destinations. The same compiler object emits separate sections
for both symbols. The reader at 0x1f38bd0 has four relocations to the
drop of Result over the state alone, bound to 0x1da9030. The outer reader
has two relocations to the drop of Result over the tuple, bound to
0x1daa3e0. Both unlinked bodies have SHA-256
`3ec7dfafcf28326e51ccbce4a3ee730e685d1ce1c9a72e0907eb3bb10428f652`.
Both CFI instruction streams and 12-byte LSDAs agree with the object.
Neither cleanup receives another window. Repointing the first tuple
cleanup to 0x1da9030 passes the relocation mask but fails [the destination
check](census.py). The outer check rejects all 7728 single-bit changes,
a one-byte shift and both one-byte extent changes.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0 and LLVM
22.1.2. Use fresh directories from the repository root. No captured
code or generated probe runs.

```sh
d=research/work-items/RE-001-foundation-unit-key
python3 "$d/stage.py" work/unit12
python3 research/work-items/RE-001-foundation-key-json/stage.py work/unique12
for out in work/unit12a work/unit12b work/u12a; do
  src=work/unit12
  if test "$out" = work/u12a; then src=work/unique12; fi
  CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$src/Cargo.toml" --target-dir "$out"
done
python3 -B "$d/census.py" work/unit12a work/unit12b work/u12a >work/unit-replay12.log
cmp "$d/offline.log" work/unit-replay12.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1dc94b0 --stop-address=0x1dc9876 artifacts/node/115/hl-node
```

Append `--write` to the census command to regenerate the compiled body and
comparison. For registration run `python3 -B "$d/register.py"` and `make catalogue`.

## Limits

The destination list is measured from #115. No placement prediction or
whole-ELF claim. memcpy and _Unwind_Resume are checked by dynamic symbol,
and the tuple vtable by header and method slot at +24. That slot
resolves to 0x26a13d0. The compiled Expected::fmt symbol in unit 13
matches the 25-byte FDE outside a single PC32 at +14, referencing
"a tuple of size 2" at 0x5f3f54. This is a witness for the existing
[expected literals comparison](../RE-002-node115-json-expected-literals-link/).
The remaining helper bodies, formatter sink, CIE and personality remain
open. Paths differ. The line at 0x6422b68 matches 1750:17. The read.rs
mismatch at 0x64229e8 remains 597:9 versus 570:9. Unit is a model for
this decode path. Neither the original type names nor the stand-in vote
ordering are established. No gate change. Next compare the downstream iterator
cleanup at 0x247fd40 with this unit-key build.
