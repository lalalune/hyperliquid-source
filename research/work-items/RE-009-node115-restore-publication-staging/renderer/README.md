# RE-009 #3910 · Restore move rendering on Linux x86-64 node #115

SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `fc40226ba0f705dcdfd92f2a39bdfda576062904`. Storage, static proof only.

The [writer packet](../README.md) left the renderer opaque. The
[copy packet](../../RE-009-node115-restore-directory-copy/README.md)
identifies shlex 1.3.0, the Nul error vtables and the shared runner.
The move selects a different output tag. This check connects its two path
slices to the collector's later-item branch and tests which rejections
and text transformations apply to the staged height.

## Observations

[Selected instructions](target.txt) use ELF VAs in hex. An arrow resolves
an R_X86_64_RELATIVE addend. FDEs delimit linear decoding only.

* The writer calls 1501360 via 64e0978 at 15024cf. Below cursor 64 it
  reads a u32 at state+10h+4*cursor and advances the cursor. The display
  at 156d7f0 precedes the decimal word at 1688a20, separated by the
  underscore at 439955+2. The scalar 15015b1..15015c9 selection and
  vector constants replace ASCII space with underscore in the generated
  leaf. See the [name analysis](../../RE-012-generated-name-115/README.md)
  for SIMD and formatter details. The directory prefix at 44b7f0 and
  base path are added afterwards. On write and parent success the writer
  forwards staged and destination slices at 150263f..150264b.
* After the metadata checks, 1502e49 passes three 16-byte slices
  (mv, staged, destination) and a zero quoter flag to 15b0450.
  The first word survives, so both paths use 1541187 onward. The trim
  result only controls omission at 154119d. The original pointer and
  length in r13 and rbp reach 5c67050. The join at 15b0546 uses 468cca,
  one ASCII space between retained words.
* With flag zero, a NUL at 5c67479 produces 2^63+1. A borrowed success
  at 5c67496 uses 2^63. The collector compares against the former at
  15411c5 and sets status one at 1541277. The adapter skips joining,
  frees temporaries and writes 2^63 at 15b05f8. Negating that word
  overflows at 1502e56, taking 1502f5a to 14cca10 before the runner.
  The Display method at 5c66f50 selects 45 bytes at 947209. This is
  a renderer-level case. A path containing NUL can fail much earlier
  during filesystem operations. No live restore failure was observed.
* Success supplies tag zero at 1502e81. The runner draws another name
  at 1535ff8 for its output path and checks the parent at 1536072
  before searching the joined bytes for `2>&1` at 15360e5. A hit
  keeps the original through 15360ee..15360f6. On a miss the first
  and last bytes are checked for opening and closing parentheses.
  Tag zero then selects 44e478, the discard format. The copy format
  at 466ac0 does not apply here.

## Implications and controls

The generated ordinary leaf needs no quoting under the masks at
5c67122 and 5c6712f. Spaces in the base survive. The actual height
leaf follows a slash, so a home ending in a space places it **inside**
the complete path. A trailing space on a generic nonblank argument
also survives inside quotes. A blank-only argument disappears.
The fixed mv prefix excludes a leading opening parenthesis. A final
closing parenthesis cannot be plain under the masks, and a quoted
segment ends in a quote. Thus the raw runner's `invalid cmd` guard
is distinct from quote failure. The raw guard tests intentionally
bypass rendering. Quoted contiguous `2>&1` in either path still skips
the discard format. A space inside the token or a word boundary breaks
the match. These are byte-string predictions only.

[Offline results](offline.txt) retain the original name test, two
counterfactuals and four passing tests. In renderer.rs change
`["mv", src, dst]` to `["mv", src, dst.trim()]` or independently set
`p.capture = None` and rerun the proof to reproduce the respective
one and three failures. Restore the original between runs. The 127
nonzero ASCII suffixes after d give 70 plain and 57 quoted results.
The test-only crate imports the existing pure copy model. Building
`-p shlex@1.3.0` against the full copy manifest offline failed on
missing tikv-jemallocator. This test uses cached anyhow 1.0.104 only
for diagnostics and pins shlex 1.3.0. No allocator or ABI comparison.

## Replay from the repository root

Use the existing make index and make fde-index outputs, Python 3.12.3
and Capstone 4.0.2 for exact operand spelling. The replay checks all
112 selected rows without masks. The digest check precedes the tests.

```sh
python3 -B - <<'PY'
from pathlib import Path
import capstone as cs, struct, hashlib
b = Path("artifacts/node/115/hl-node").read_bytes()
rows = Path("research/work-items/RE-009-node115-restore-publication-staging/renderer/target.txt").read_text().splitlines()
assert hashlib.sha256(b).hexdigest() == rows[0].split()[5]
rel = {a:v for a,t,v in struct.iter_unpack("<QQq", b[0x6be8:0x6be8+0x163cc8]) if t == 8}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
fde = Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]
bounds = {tuple(int(x,16) for x in line.split()[:2]) for line in fde}
count = 0
for row in rows[1:]:
    if row.startswith("FDE "):
        a,z = (int(x,16) for x in row[4:].split(".."))
        assert (a,z) in bounds
        ops = {i.address:i for i in md.disasm(b[a-4096:z-4096],a)}
        last = ops[max(ops)]
        assert last.address + last.size == z
        continue
    i = ops[int(row.split()[0],16)]
    dest = ""
    if "rip" in i.op_str:
        d = i.address+i.size+i.disp
        dest = f" @ {d:x}" + (f" -> {rel[d]:x}" if d in rel else "")
    assert row == f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}{dest}", row
    count += 1
print(count, "instruction records verified")
PY
cargo +stable test --offline --locked --manifest-path src/node115-db/Cargo.toml --target-dir work/renderer/db --test file_publication generated_names_follow_the_native_display_shape -- --exact
cargo +stable test --locked --offline --manifest-path research/work-items/RE-009-node115-restore-publication-staging/renderer/Cargo.toml --target-dir work/renderer/db --test renderer -- --test-threads=1 --nocapture
```

No captured code or rendered text executed. No staging code or gate
changed. Actual clock and random values, refill behavior, configured
base, process behavior and equivalence of direct execution remain open.
A next static check is to trace the configured base initialization.
