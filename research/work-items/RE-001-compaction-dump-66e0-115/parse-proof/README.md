# RE-001 #3906 — Which values reach the #115 write-stall parser?

Foundation / native RocksDB dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fa88767f15202fa66f24ec647d3b36e827c6661d`, PR #11224
`c53793c93821ce3b531c590f5c0983d19bcd7448`.

**No active dump reconstruction blocker demonstrated.** The PR corrects
four numeric results relative to host libc. Only one of those four inputs
returns normally through the #115 wrapper under the observed libc behavior.
All four lie outside the decimal strings produced here. The parent model's
stated clamp and zero fallbacks cannot serve as a general wrapper oracle.

## Static observations

Addresses are ELF VAs. [target.log](target.log) adds the caller controls,
producer, PLT relocations and table decode to the parent excerpts. The nine
printed body hashes agree with the existing RocksDB source-linked catalogue
records and their FDE extents. Names below use those records. No masks or
new matching credit.

* [Dump](../main.txt) `0x5ef66e0` receives update in ESI and output in RDX
  (`0x5ef66e8, 0x5ef66fb`). Periodic call `0x5ef80f7` sets update, while
  `0x5ef818d, 0x5ef81b5` clear it. Both paths join at `0x5ef786a` and pass
  RDX = rsp+0x78 at `0x5ef78a1`. The [stall routine](../sibling_6280.txt)
  saves RDX at `0x5ef62a9`. A separate write-stall handler zeros EDX at
  `0x5ef65e8`, so its call takes `0x5ef6388 → 0x5ef63d2` past both parses.
* `0x5ef62e9` fills a fresh local map. The [producer](../final.txt) adds
  owner counters from +0xb8+8×index to two zeroed qwords at `0x5ef5ffb`
  and `0x5ef6170`. The additions wrap before formatting. At `0x5ef60c8`
  and `0x5ef6109`, `std::to_string(unsigned long)` at `0x5d4f970` formats
  those qwords. Unsigned thresholds, division by 100, the reconstructed
  00–99 pair table and final +0x30 digit explain the output alphabet.
  Calls to `0x5fc9ed0/0x5fc9f80` select total-stops/total-delays. Both
  values are assigned via `0x5ef40a0` then `0x5eebb20` before return.
* After streaming the map, the same keys and map lookup feed `0x61d1540`
  at `0x5ef63a2/0x5ef63bd`. The wrapping add at `0x5ef63c6` drives the
  nonzero interval branch and writes the sum through the saved pointer.
  Update controls the later copy to owner+0x6e0 at `0x5ef7e87`.
  Thus ordinary successful production supplies only decimal u64 values.
  Even a wrapped counter has no sign, whitespace, suffix or excessive magnitude.

## Conversion and controls

[ParseUint64](../parse_u64.txt) copies through strlen, saves and clears errno,
and passes a real end pointer and base 10 at `0x61d15e7`. PLT `0x63f1970`
jumps through `0x64ee908`, relocated to `__isoc23_strtoull@GLIBC_2.38`.
End equal to start branches to `0x61d1756` (invalid_argument). Otherwise
errno 34 branches to `0x61d1719` (out_of_range). Both throw sites use
`"stoull"` at `0x434345`. Zero errno restores the saved value. If bytes
remain, the first unconsumed byte indexes the signed relative table at
`0x97e998` after subtracting 'G' and checking the unsigned index ≤45.
K/M/G/T in either case shift the u64 left by 10/20/30/40 respectively.
Other bytes leave it unchanged.

[compare.log](compare.log) records host glibc 2.39, C locale, UTF-8 bytes.
Both suites pass individually. PR tests on base fail first on negative
overflow. Numeric agreement with libc alone rises from 16/20 to 20/20.
Applying the static branches to those results gives the following distinctions.

* Both overflow signs throw. Negative maximum magnitude still returns 1.
* Two leading non-ASCII digits, NBSP before 42, empty input and abc consume
  zero bytes and throw. A non-ASCII digit after ASCII 12 instead terminates the prefix
  at 12. The PR fixes that case. All six ASCII whitespace bytes before +42
  work in both revisions.
* Both models omit the four tested shifts, e.g. 2K gives 2048 in the
  wrapper. A space immediately after 2 in 2 K prevents scaling.
* Both models pass four decimal sum controls including max+1 → 0.

These are static deductions with a host libc probe. Runtime library binding,
locale, exception handling above the wrapper and actual node invocation
remain unverified. Next question for broader parser work is which of the
[other callers](../callers.tsv) pass free-form strings. No captured execution,
Rust build, implementation change or gate claim.

## Reproduction

Run from the checkout root after `make index fde-index`. The parent check
used `ln -s ../artifacts/node/115/hl-node work/hl-node-115.bin` in an empty
alias slot and `python3 -B research/work-items/RE-001-compaction-dump-66e0-115/verify.py`.
It passed on `6aab5d76a17fdc39c60c52d4732350a8430a121b` before refresh.
The packet, tool and test were unchanged on the base above. Both log commands
were rerun there. Review the two Python blobs before running the comparison.
Only those files are extracted from each revision under ignored work/.

### target.log

```bash
set -euo pipefail
export LC_ALL=C
b=artifacts/node/115/hl-node
echo "RE-001 #3906 Linux x86-64 #115"
sha256sum "$b"
objdump --version | sed -n 1p
readelf -WS "$b" | grep -E ' (\.rodata|\.text|\.plt) '
readelf -Wr "$b" | grep -E 'throw_(invalid_argument|out_of_range)PKc|isoc23_strtoull'
dump() { objdump -dw --start-address="$1" --stop-address="$2" "$b"; }
dump 0x61d1540 0x61d178b | grep -E '^ 61d(15cd|15dd|15e7|15f4|15f7|15ff|1602|1630|1646|1730|176d):'
dump 0x5ef5d40 0x5ef65de | grep -E '^ 5ef(60c8|60cd|6109|610e|62e9|6388|63a2|63bd|63c6|63c9):'
dump 0x63f1050 0x63f1986 | grep -E '^ 63f(1050|1970|1980):'
dump 0x5ef65e0 0x5ef81cb | grep -E '^ 5ef(65e8|65ea|7889|78a1|80ec|80f7|818b|818d|81ab|81b5):'
dump 0x5d4f970 0x5d4fcdd | grep -E '^ 5d4(f996|f99a|f9c4|fa3f|fb0a|fb17|fb26|fb35|fb3b|fb64|fb67|fc60|fc6c):'
python3 - <<'PY'
from pathlib import Path
import hashlib,json,struct
b=Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(b).hexdigest()=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
windows={x['start']:x for x in json.load(open("research/catalogue/byte-coverage.json"))["windows"]}
fde={int(a,16):int(z,16) for a,z,*_ in (s.split() for s in open("work/index/node-115-fde.tsv") if s.startswith("0x"))}
for a in (0x5d4f970,0x5ef5d40,0x5ef6280,0x5ef65e0,0x5ef66e0,0x5ef8050,0x5ef8180,0x5ef81a0,0x61d1540):
    x=windows[a]
    h=hashlib.sha256(b[a-4096:fde[a]-4096]).hexdigest()
    assert x["raw_equal"] and x["end"]==fde[a] and h==x["target_body_sha256"]
    print(x["id"],hex(fde[a]),h)
print(b[0x434345:0x43434c])
j=0x97e998
targets=[j+d for d in struct.unpack_from("<46i",b,j)]
print("default",targets.count(0x61d1688),"others",[(chr(71+i),hex(a)) for i,a in enumerate(targets) if a!=0x61d1688])
pairs=bytearray(201)
for i,a in enumerate([0x451750,0x453230,0x456910,0x453e00,0x451db0,0x452ba0,0x455590,0x456240,0x456920,0x4528d0,0x456250,0x453240,0x454870]):
    pos=min(i*16,185)
    pairs[pos:pos+16]=b[a:a+16]
assert pairs[:200]==b''.join(b'%02d'%i for i in range(100))
print(pairs)
PY
```

### compare.log

```bash
set -euo pipefail
export LC_ALL=C
base=fa88767f15202fa66f24ec647d3b36e827c6661d
pr=c53793c93821ce3b531c590f5c0983d19bcd7448
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" | sha256sum -c -
echo "RE-001 #3906 Linux x86-64 #115"
sha256sum "$b"
python3 -V
getconf GNU_LIBC_VERSION
cargo +stable --version
w=$(mktemp -d work/parse-proof.XXXXXX)
m=tools/compaction_dump_66e0_115.py
t=tests/test_compaction_dump_66e0_115.py
for rev in "$base" "$pr"; do
  echo "$rev"
  mkdir -p "$w/$rev"/{tools,tests,artifacts/node/115}
  ln -s "$PWD/$b" "$w/$rev/$b"
  for f in "$m" "$t"; do git show "$rev:$f" > "$w/$rev/$f"; done
  (cd "$w/$rev" && sha256sum "$m" "$t")
  python3 -B "$w/$rev/$t" > "$w/$rev/test.log"
  grep -E '^ok (parse_u64|stall_sum)|ALL TESTS' "$w/$rev/test.log"
done
echo "PR tests on base"
cp "$w/$pr/$t" "$w/$base/tests/review.py"
rc=0
python3 -B "$w/$base/tests/review.py" > "$w/cross.log" 2>&1 || rc=$?
test "$rc" = 1
grep '^AssertionError: parse_u64 negative overflow' "$w/cross.log"
python3 -B - "$w/$base/$m" "$w/$pr/$m" <<'PY'
import ctypes as c, locale, runpy, sys
before, after = [runpy.run_path(path) for path in sys.argv[1:]]
print("LC_ALL",locale.setlocale(locale.LC_ALL,"C"))
parse = c.CDLL("libc.so.6",use_errno=True).__isoc23_strtoull
parse.argtypes = [c.c_char_p,c.POINTER(c.c_void_p),c.c_int]
parse.restype = c.c_ulonglong
print("UTF-8 input | libc u64 | bytes consumed | errno | base | PR")
for s in ["0","42","18446744073709551615","18446744073709551616",
          "-18446744073709551615","-18446744073709551616","-1",
          "\u0663","\u00b2","12\u06634"," \t\n\v\f\r+42","\u00a042",
          "","abc","12x","2K","3m","4G","5t","2 K"]:
    buf,end = c.create_string_buffer(s.encode()),c.c_void_p()
    c.set_errno(0)
    value = parse(buf,c.byref(end),10)
    err = c.get_errno()
    print(ascii(s),value,end.value-c.addressof(buf),err,
          before["parse_u64"](s),after["parse_u64"](s),sep=" | ")
for a,b in [(0,0),(10,32),(2**64-1,1),(2**64-1,2)]:
    got = [v["stall_sum"](str(a),str(b)) for v in (before,after)]
    print("stall",a,b,"base/PR",got)
    assert got == [(a+b)%2**64]*2
PY
```
