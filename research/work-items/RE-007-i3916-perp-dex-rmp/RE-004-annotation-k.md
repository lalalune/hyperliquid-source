# RE-004 Exchange — final Annotation.k sequence

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ba7c199a9e9ed6f7e350fc1a3aa2456e87d234c3. The crate and packet
match 37e357ef43a2fb0af43675772e1123ab2953f35e by scoped git diff
in the shallow checkout. The prior n proof is unchanged.

## Evidence

Change types: non-ui
Proof of change: The existing Vec<String> in src/node115-exchange-perp-dex-rmp/src/main.rs
always contributed one field. The Rust derive now skips k when its length
is zero. Both empty cases failed with the old derive and the same new tests.
Runtime logs: RE-004-annotation-k.log contains the native excerpts, input hashes,
offline comparison and controls. No captured executable was run.
Test results: Eight crate tests passed with unchanged Cargo.lock. Four new tests
compare eight mode/length combinations. With four neighbors present, the old
empty named result had header 85 and tail a1 6b 90, positional 95 and 90.
The new results are 84 and 94 with zero tail bytes. The nonempty controls
match before and after, including unsorted duplicate strings, embedded empty
elements, UTF-8 byte lengths and the fixarray to array16 transition.

### Observed instructions

Original ELF virtual addresses, .text file offset = VA minus 0x1000,
.rodata file offset = VA. Selected call sites and success paths only.

* 0x4200fdb references perp_to_annotation at 0x7c89e2. The +0x1e0
  argument at 0x4200ff5 goes to 0x3c6edf0. Calls at 0x3c6eebd and
  0x4158bc8 lead through 0x4158810 to 0x3be1ca0.
* 0x3be1cfe saves value+0x40 at rsp+0x28. CMP against one and SBB
  edx,-1 add 1 minus unsigned borrow to the field count. Zero adds
  nothing. Serializer byte +0xb selects map (0x3d4f6d0) or array
  (0x3d50270). At 0x3be1ea2 the saved zero jumps to 0x3be1eeb,
  skipping the entire field. Otherwise flag 1 writes one byte from
  0x7b9b12 (6b) via 0x41c6110. Flag 0 goes directly to 0x3be1ecb.
* Both paths pass value+0x30 to 0x4130560. At 0x4130575 the helper
  loads pointer and length at +8 and +16, making the length the same
  value+0x40. It computes 24 times length. For a u32 count, 0x41305cc
  calls 0x3d50270 regardless of outer mode. A separate byte +0xc
  can peel the first element (0x4130616) and advance the cursor by
  24. Otherwise iteration starts at the base. 0x4130630..0x4130651
  loads each pointer/length pair at +8/+16, calls 0x41c6110 and
  advances by 24 to the computed end.
* 0x3d50289 selects 90 below 16, dc for 16..65535.
  0x3d52353 combines 90 with the low nibble. 0x3d50380 swaps the
  count bytes before the array16 store. 0x41c6126 selects a0 below
  32 bytes, 0x3d52339 combines the low five bits, and 0x41c6429
  skips only the payload copy at zero. The indirect call at 0x41c643a
  resolves through 0x64df508 to memcpy.

### Inference and limits

With the locked MessagePack codec, these operations support an ordered
sequence of strings in both modes, omitted only for an empty list. The
tests compare the count and complete suffix after a fixed neighboring
marker. Other fields remain stand-ins. No claim about upstream collection
construction, exact source type, inputs above u32, error paths, all
helpers, ABI, vtables, full data/relocation closure or ELF identity.
No field-level byte masks or compiled child window. No gate change.
Next check would be a separate compiled comparison of the child writer.

## Reproduce

From the repo root in Bash, Linux x86-64, using the pinned vendored build.
For the failing control in a disposable copy, remove just the two added
lines immediately before pub k (comment and Vec::is_empty attribute),
run the cargo command, then restore those lines and repeat.

```bash
export CARGO_BUILD_JOBS=4 CARGO_NET_OFFLINE=true
n=artifacts/node/115/hl-node
d=research/work-items/RE-007-i3916-perp-dex-rmp
c=src/node115-exchange-perp-dex-rmp
sha256sum -c "$d/MANIFEST.sha256"
sha256sum "$n" "$c/src/main.rs" "$c/Cargo.lock"
rustc +1.95.0 --version
cargo +1.95.0 --version
objdump --version | head -1
readelf -SW "$n" | grep -E ' \.text | \.rodata '
for r in 4200fd4:420100a 3c6eeaf:3c6eecb 41589de:41589f3 4158bbf:4158bcd 3be1cae:3be1cb7 3be1cfe:3be1d22 3be1d52:3be1d5f 3be1ea2:3be1ef4 4130560:4130669 3d4f6de:3d4f735 3d5027e:3d50310 3d5037e:3d50393 3d52310:3d5235e 41c611e:41c6133 41c620f:41c626f 41c63bc:41c63ca 41c6429:41c6452; do
  objdump -Mintel -d --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n"
done
objdump -s --start-address=0x7b9b12 --stop-address=0x7b9b13 "$n"
objdump -s --start-address=0x7c89e2 --stop-address=0x7c89f4 "$n"
readelf -rW "$n" | grep -i '064df508'
cargo +1.95.0 test --locked --offline --manifest-path "$c/Cargo.toml" -- --nocapture --test-threads=1
python3 "$d/verify.py"
python3 tools/run_tests.py --only test_exchange_perp_dex_rmp_115.py
```

### Parent regression

Three of four focused Python tests passed. The stock rebuild selector
expected B1D where rustc emitted B1E, the same mismatch recorded on the
base. This separate check allows only that backreference variant and
requires one hit. It compares all 1,338 rebuilt bytes to the saved bodies
and all records except descriptive relocation names. The saved bodies
match 1,170 bytes raw against #115, with only the existing recorded
relocation masks needed across three parent windows. All 15 data fields
agree and nine corruption controls are rejected. This validates the live
source pin for the parent comparison only.

```bash
python3 - "$d/verify.py" "$c" <<'PY'
import pathlib, runpy, sys
v = runpy.run_path(sys.argv[1])
cfg, target = v['load_config'](), v['Target']()
doc, saved, controls, fields = v['check_committed'](cfg, target)
funcs = v['build'](pathlib.Path(sys.argv[2]).resolve())
for w in cfg['windows']:
    name = w['symbol']
    choices = {name, name.replace('B1D_14FallibleWriter','B1E_14FallibleWriter')}
    hits = [v['plain_name'](s) for s in funcs if v['plain_name'](s) in choices]
    print(w['start'],hits)
    assert len(hits)==1
    w['symbol']=hits[0]
body, rows = v['make_records'](cfg,target,funcs)
def compare(rows):
    return [dict(row, relocations=[{k:x for k,x in r.items() if k!='symbol'} for r in row['relocations']]) for row in rows]
assert body==saved and compare(rows)==compare(doc['records'])
print('identical saved bytes',len(body),'records equal excluding relocation names',len(rows),'controls',controls,'fields',fields)
PY
```
