# RE-004 Exchange — when does Annotation emit n?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1b666c8e873b923cd85eaa2c55a6a74fc66b97b3. Independent Rust change
in src/node115-exchange-perp-dex-rmp/src/main.rs, using its unchanged
Cargo.lock. RE-004-annotation-n.log records the tested source hash, tool
versions, native bytes, test output and parent comparison.

## Evidence

Observed ELF VAs (.text file offset = VA − 0x1000, .rodata offset = VA).
At 0x4200fdb the named path references the 18 bytes at 0x7c89e2
(perp_to_annotation). The +0x1e0 field goes to 0x3c6edf0 at 0x4201005,
then 0x3c6eebd calls 0x4158810. The contiguous path advances by 0x78
and takes the value at +8 (0x41589ea). At 0x4158bc8 the value writer
is 0x3be1ca0. These are selected call sites and blocks only.

* 0x3be1ceb loads the qword at value+0x48 and saves it at rsp+0x30.
  NEG followed by SETNO adds one to the count except for 0x8000000000000000,
  the only input whose signed negation overflows. The count reaches
  0x3d4f6d0 or 0x3d50270 according to serializer byte +0xb.
* 0x3be1d75 loads that same sentinel into r12. At 0x3be1e64 the saved
  word is compared with r12. JE (74 37) lands at 0x3be1ea2, the next
  field check. Otherwise a zero serializer flag skips just the key.
  RIP-relative LEA at 0x3be1e72 selects 0x7b9b11 (6e, n), length 1.
  Calls at 0x3be1e81 and 0x3be1e97 select 0x41c6110. The second takes
  +0x50 and +0x58 without testing length. The following key is k.
* Inference using the existing parent helper identifications and the
  vendored MessagePack codec: Option<String> with an absent capacity
  niche. None contributes zero fields. Some("") contributes one even
  with zero length. This follows from both the count and emission paths.

## Reproduce

From the repository root, use bash with rustc 1.95.0 and vendored dependencies.

```bash
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=4
p=research/work-items/RE-007-i3916-perp-dex-rmp
d=src/node115-exchange-perp-dex-rmp
b=artifacts/node/115/hl-node
sha256sum -c "$p/MANIFEST.sha256"
sha256sum "$b"
readelf -SW "$b" | grep -E ' \.text | \.rodata '
for pair in 4200fd4:420100a 3c6eeaf:3c6eecb 41589de:41589f3 4158bbf:4158bcd 3be1ca0:3be1edf; do
  objdump -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
for pair in 7b9b11:7b9b13 7c89e2:7c89f4; do
  objdump -s --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
cargo +1.95.0 test --locked --offline --manifest-path "$d/Cargo.toml" --target-dir "$d/target" -- --nocapture --test-threads=1
python3 "$p/verify.py" --rebuild
python3 tools/run_tests.py --only test_exchange_perp_dex_rmp_115.py
```

To repeat the failing control, use the base main.rs with the new tests.
The temporary manifest resolves its relative dependencies from the original crate.

```bash
B=$(mktemp -d work/annotation.XXXXXX)
mkdir "$B/src"
cp "$d"/Cargo.{toml,lock} "$B"
cp "$d/src/l1.rs" "$B/src"
sed -i "s|path = \"\.\./|path = \"$PWD/$d/../|g" "$B/Cargo.toml"
git show 1b666c8e873b923cd85eaa2c55a6a74fc66b97b3:"$d/src/main.rs" > "$B/src/main.rs"
sed -n '/^#\[cfg(test)\]/,$p' "$d/src/main.rs" >> "$B/src/main.rs"
cargo +1.95.0 test --locked --offline --manifest-path "$B/Cargo.toml" --target-dir "$d/target" -- --nocapture --test-threads=1
```

The base wrote a1 6e c0 or c0 and counted five. Both absence tests failed.
All three tests now pass. None leaves an empty span with count four.
Some("") and Some("é") retain count five and their expected string bytes.

## Parent regression check

The standard rebuild failed on symbol lookup (3/4 focused tests passed).
On both base and candidate, build and pick found a 446-byte serializer
with B1E in the v0 backreference where the saved selector uses B1D.
The direct check below uses the unique observed name in memory. It preserves
all body bytes and uses the verifier's comparison of relocation records,
excluding descriptive relocation names. All 1,338 rebuilt bytes match the
saved build. Against #115, 1,170 bytes match raw, all three parent ranges
qualify with the existing relocation masks, 15 data fields agree and nine
controls are rejected. No verifier or parent records changed.

```bash
D=$p
C=$d
python3 "$D/verify.py"
python3 - "$D/verify.py" "$C" <<'PY'
import runpy,sys,pathlib
v=runpy.run_path(sys.argv[1])
c,t=v['load_config'](),v['Target']()
doc,committed,controls,fields=v['check_committed'](c,t)
f=v['build'](pathlib.Path(sys.argv[2]).resolve())
for i in c['windows']:
    old=i['symbol']
    new=old.replace('B1D_14FallibleWriter','B1E_14FallibleWriter')
    hits=[k for k in f if v['plain_name'](k)==new]
    assert len(hits)==1 and new!=old
    print(i['start'],new)
    i['symbol']=new
bodies,records=v['make_records'](c,t,f)
def plain(rows):
    return [{**r,'relocations':[{k:x for k,x in a.items() if k!='symbol'} for a in r['relocations']]} for r in rows]
print('built',len(bodies),'bytes identical:',bodies==committed,'records identical excluding relocation names:',plain(records)==plain(doc['records']),'controls',controls,'fields',fields)
assert bodies==committed and plain(records)==plain(doc['records'])
PY
```

## Limits

Six synthetic comparisons against static control flow. No target execution,
field-level normalization or new compiled window. The parent comparison
does not establish child identity. Neighboring types are stand-ins. No
complete ABI, helper, relocation, data, vtable, error path or ELF claim.
No gate change. An independent compiled comparison of the child writer
would be needed to establish its identity.
