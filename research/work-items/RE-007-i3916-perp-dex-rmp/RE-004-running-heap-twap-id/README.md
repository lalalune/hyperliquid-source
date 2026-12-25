# RE-004 Exchange | running_heap entry twap_id

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1. Independent MIT Rust in
src/node115-exchange-perp-dex-rmp/src/lib.rs. Only this field and this packet.
No target execution or external data.

## Evidence

Change types: non-ui
Test results: offline.log covers two rustc builds, 22/22 cases each, four detected mutations.
Proof of change: base main.rs models a heap element as a scalar u64. For synthetic ID 128 a scalar has no field key. The new projection emits a7 74 77 61 70 5f 69 64 cc 80 in named mode and cc 80 in positional mode. It leaves the outer stand-in unchanged.
Runtime logs: offline.log contains static disassembly, Rust test output and control mismatches. The leading 42 hex in test vectors is a caller sentinel.

### Observations

All addresses are original ELF VAs. File offsets equal VA for .rodata and VA minus
0x1000 for .text. Selected instruction slices only, no function extent claim.

* 0x4200f9d references twap_tracker at 0x7c89d6. Parent +0x188 reaches
  0x38c8540 at 0x4200fc4. The first key at 0x38c85bc references running_heap
  at 0x7a14e7. The unchanged tracker pointer reaches 0x415f880 at 0x38c85e1.
* 0x415f899 loads pointer and count at +8 and +16. The loop calls
  0x38cb000 at 0x415f979 and advances by 0x28. The entry writer takes
  three fields in named mode. At 0x38cb114 the +11 mode byte gates a
  seven-byte key at 0x7a1531 via 0x41c6110. For length seven, 0x41c612c
  selects a0 and 0x3d52339 masks and ORs the length. Both modes reach
  0x38cb135, loading the first qword into RDX for 0x3d517e0.
* Unsigned compares at 0x3d517f0 and 0x3d5183c split at 256 and 65536.
  DL sign at 0x3d51810 splits the low range at 128. The shift by 32
  at 0x3d5185e separates the upper widths. Direct DL store or cc plus DL
  appear at 0x3d51825 and 0x3d51925/0x3d519c3. The cd/ce/cf helpers
  rotate SI or byte-swap ESI/RSI before stores at 0x3d51dd1, 0x3d51fff,
  0x3d52193.

### Inference and limits

This supports a shortest unsigned MessagePack value with big-endian payload,
no arithmetic conversion, and a fixstr key only in named mode. The comparison
extracts key, markers and bounds from pinned bytes and uses manually interpreted
branch and endian semantics. No native execution, normalization masks, compiled
body equality, coverage or gate claim. The original type name, error and allocation
paths, complete helper and data closure, ABI, relocations and vtables remain
unverified. No heap operations or integration with the outer binary. Next check
the first field's nested serialization separately.

The first exploratory offset mutation also moved fixture initialization and
survived. The replay limits mutations to implementation lines, preserving inputs.

Cargo library check passed with dependency warnings via
`cargo test --offline --locked --lib --manifest-path src/node115-exchange-perp-dex-rmp/Cargo.toml`.

## Reproduce

Run from repository root with Bash. Capture combined output in offline.log,
stripping trailing whitespace only. Temporary test binaries go under work/.

```bash
set -eu -o pipefail
c=src/node115-exchange-perp-dex-rmp
b=artifacts/node/115/hl-node
echo "RE-004 Exchange Linux x86-64 node #115"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
sha256sum "$b" "$c/src/lib.rs" "$c/Cargo.lock"
rustc -V
objdump --version | head -1
uname -sm
git show 094b568c5bef2108e9023ec4404817bcd19fcde1:$c/src/main.rs | grep running_heap
readelf -WS "$b" | grep -E ' .text | .rodata '
for pair in 4200f96:4200fc9 38c8550:38c85e6 415f899:415f8ad 415f970:415f995 38cb010:38cb038 38cb114:38cb155 41c6126:41c6133 41c6222:41c6249 3d52310:3d52344 3d517f0:3d51891 3d51918:3d5193d 3d519ba:3d519ca 3d51d10:3d51dd5 3d51f40:3d52003 3d520d0:3d52197; do
  objdump -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
mkdir -p work
w=$(mktemp -d work/heap-id.XXXXXX)
for level in 0 3; do
  rustc --edition 2021 --test -C opt-level=$level "$c/src/lib.rs" -o "$w/test"
  "$w/test" --nocapture | tee "$w/results"
  python3 - "$b" "$w/results" <<'PY'
import sys,re
raw=open(sys.argv[1],"rb").read()
def code(va,n):
    return raw[va-4096:va-4096+n]
for va,key in [(0x7c89d6,b'twap_tracker'),(0x7a14e7,b'running_heap'),(0x7a1531,b'twap_id')]:
    assert raw[va:va+len(key)]==key
    print(hex(va),key)
assert code(0x38cb135,3)==bytes.fromhex('498b17')
def imm(a):
    assert code(a,3)==bytes.fromhex('4881fa')
    return int.from_bytes(code(a+3,4),'little')
assert code(0x3d51810,4)==bytes.fromhex('84d20f88')
limits=[128,imm(0x3d517f0),imm(0x3d5183c),1<<code(0x3d51861,1)[0],1<<64]
tags=[code(a,1) for a in (0x3d51928,0x3d51d3a,0x3d51f6a,0x3d520fb)]
prefix=bytes([code(0x3d52340,1)[0] | code(0x38cb123,1)[0]])+key
print(limits,tags,prefix)
rows=re.findall(r'0x([0-9a-f]+) named=(true|false) \[([^\]]+)\]',open(sys.argv[2]).read())
assert len(rows)==22
for h,mode,data in rows:
    x=int(h,16)
    i=next(j for j,m in enumerate(limits) if x<m)
    value=bytes([x]) if not i else tags[i-1]+x.to_bytes(1<<(i-1),'big')
    assert bytes.fromhex(data.replace(',',''))==b'B'+prefix*(mode=='true')+value
print('22/22 agree with static inference')
PY
done
for mutation in 's/entry\[\.\.8\]/entry[8..16]/' 's/to_be_bytes/to_le_bytes/' 's/0xcc/0xcd/' 's/twap_id"/twap_ix"/'; do
  echo "$mutation"
  sed "1,/^#\\[cfg(test)\\]/$mutation" "$c/src/lib.rs" > "$w/control.rs"
  rustc --edition 2021 --test "$w/control.rs" -o "$w/control"
  if "$w/control" > "$w/failure" 2>&1; then exit 1; fi
  grep -E 'left:|right:|test result: FAILED' "$w/failure"
done
```

## Repository checks

make doctor reported no Ghidra. make verify timed out in the initial combined
call and passed separately before edits. timeout 240 make test stopped at
module 25/6282 (124). timeout 240 make catalogue-check reported stale
research/catalogue/components.json (2). No shared files changed. No prior
manifest pinned the new library. The parent packet's four crate pins were
checked against HEAD, excluding pre-existing working tree changes.
