# RE-006 #3915 · Which window does priority expiry use?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The orderbook at `84b1de1958661a6d6ee275e6595820e2875229f1` required
explicit seconds. At `d069949e4dfe50648c487927972431c09e84d0be`
the same code and lockfile remain. This adds only the missing-field
constant and a ring boundary test in `src/node115-orderbook/src/priority_level.rs`.

## Observations

[Static bytes](static.log) use ELF VAs and stack offsets within each
frame. Starting leads were [the caller trace](../caller-times/README.md),
[the Locus sequence](../../RE-008-locus-msc-fields-115/README.md),
[the named arms](../../RE-008-locus-msgpack-fields-115/README.md) and
[the writer](../../RE-009-node115-rmp-locus-misc-root/README.md).

* At 0x5480d2d the writer passes +0xa38 to 0x5677a50. Its named
  path emits three bytes each at 0x929397 and 0x92925f (`msc`, `apw`).
  The latter value is the double at +0x20, thus +0xa58 overall.
* Inside 0x328f250, dispatch slot zero at 0x70db10 reaches 0x328f63c.
  The duplicate arm names `apw` at 0x7940c8. The presence word at
  rsp+0xd8 starts at zero. Tag 9 from 0x46f3cb0 copies the payload
  at +0x88 to +0x158 and sets presence to one. Other tags branch
  away. The magnitude mask and SETE at 0x46f3d70 allow a decoded
  zero through the success store. At 0x3290409 a set low bit skips
  the load of 0.4 from 0x459098. On normal completion +0x158 goes
  via +0x100 and RDI to output+0x20 at 0x3290758.
* The outer `msc` arm (duplicate key 0x794eb7) decodes at rsp+0xc70.
  The high half of the vector from +0xc98 minus 0x10 travels via
  +0xc50 to +0x290 minus 0x10. Thus +0xc90 becomes +0x288.
  At 0x332fbf6 the missing sentinel (2^63 + 1) selects the same
  0.4 at 0x332fc27. Otherwise 0x333080b reloads +0x288. Both paths
  use +0x30 then +0x26c8. The 0xba0-byte memcpy at 0x332e02a
  starts at +0x1c70, giving +0xa58 again.
* Insertion saves R9 at +0x28. The same base yields +0x7c0,
  +0xa70, +0xb9a and the +0x60 clock, consistent with Locus.
  It also becomes cancellation RCX at 0x23edc81. The two +0xa58
  loads reach XMM0 at calls 0x23ee8fd and 0x23cf954. Expiry
  multiplies both paths by 1000.0 (0x459a60) before the round
  helper described in [expiry](../expiry/README.md). The ring
  scales days by 86400 and seconds by 1000 before adding the
  fractional milliseconds and delay. Unsigned below at 0x23fed46
  and 0x23ff227 excludes equality.

## Interpretation and checks

Infer that Locus `msc.apw` supplies seconds. Missing input gives
400 ms. An accepted explicit value, including zero, bypasses that
fallback. This identifies a decode default only. No live setting,
exhaustive decoder or caller coverage, slab timestamp producer,
matching integration, binary equivalence or gate change is claimed.
Next trace slab timestamp creation independently of the ring clock.

[Before](before.log) passed 35 tests. [After](after.log) passed 36.
[Corruptions](controls.log) both exited 101. A zero fallback lost
the stale entry at age 399 ms. Treating 400 as seconds kept it at
age 400 ms. Stable rustfmt --edition 2024 --check on this file
reported the same existing insert_and_link wrapping at line 236
before and 240 after. That block is unchanged.

## Replay from the repository root

After make doctor verify and make index fde-index, run this for
static.log. FDEs only bound decoding. Selected instructions retain
all operands and bytes. Symbol annotations and trailing whitespace
are omitted. The .rodata VAs equal file offsets here.

```bash
set -eu
b=artifacts/node/115/hl-node
echo 'RE-006 #3915 Linux x86-64 node #115'
sha256sum "$b"
grep 'Valid signature: artifacts/node/115/' ~/doctor.log
objdump -V | head -1
python3 -V
readelf -SW "$b" | grep -E ' (\.text|\.rodata) '
readelf -rW "$b" | grep -E '00000000064(df508|e1890|e2f78) '
python3 - <<'PY'
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import check_output

node = 'artifacts/node/115/hl-node'
data = Path(node).read_bytes()
assert sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
for addr, fmt in [(0x7940c8,'3s'), (0x794eb7,'3s'), (0x929397,'3s'), (0x92925f,'3s'),
                  (0x70db10,'i'), (0x459098,'d'), (0x459a60,'d')]:
    x, = unpack_from('<'+fmt, data, addr)
    print(hex(addr), data[addr:addr+8].hex(), x)
assert 0x70db10 + unpack_from('<i', data, 0x70db10)[0] == 0x328f63c
seconds, = unpack_from('<d', data, 0x459098)
scale, = unpack_from('<d', data, 0x459a60)
assert seconds == 0.4 and scale == 1000 and seconds * scale == 400
print('deadline delta in ms', seconds * scale)
index = Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]
for row in '''
5480950 5480d2d 5480d3a;
5677a50 5677a5e 5677a6d 5677a74 5677a7c 5677af2 5677af9 5677b01 5677b10 5677b19;
328f250 328f264 328f3ac 328f607 328f61d 328f622 328f629 328f62d 328f63a 328f63c
    328f645 3290d7e 3290d8a 328f64b 328f656 328f65b 328f663 328f66a 328f670 328f53b
    328f544 328f54d 328f552 328f55a 328f567 3290409 3290411 3290413 329041b 329047a
    329048a 329066c 3290695 32906cf 32906fc 3290758;
46f3cb0 46f3cb5 46f3d39 46f3d43 46f3d49 46f3d4b 46f3d4d 46f3d66 46f3d70 46f3d73
    46f3d77 46f3d9c 46f3d9f 46f3da1 46f3da6;
332c430 332c599 332c62c 332c630 332c70d 332ce86 332ce8a 332ce92 332fc7e 332fc8d
    332cea0 332cead 332ceb2 332ceba 332cecf 332cef5 332cef9 332cf01 332cf04 332cf0a
    332cf11 332cf23 332cf61 332cf69 332cf6d 332ee32 332fbf6 332fbfe 332fc27 332fc2f
    332fc44 333080b 3330814 3330857 3330b37 3330b3f 3330b5f 3330b65 3330c3e 3330c4e
    332e01a 332e022 332e027 332e02a;
23ebea0 23ebef7 23ec792 23ec797 23ecd7a 23ecd7f 23ece0e 23ece12 23edc81 23edc8e
    23edf4a 23edf4f 23ee239 23ee23e 23ee246 23ee8f7 23ee8fd;
23ce3e0 23ce3f1 23cf921 23cf926 23cf930 23cf93c 23cf954;
23fea20 23fea31 23fea93 23fea99 23feaa1 23febee 23fecfd 23fed04 23fed09 23fed10
    23fed14 23fed1b 23fed2a 23fed41 23fed46 23ff0e5 23ff0f3 23ff0fb 23ff101 23ff1a0
    23ff1af 23ff20f 23ff21a 23ff227
'''.strip().split(';'):
    start, *sites = row.split()
    fde, = [l for l in index if l.startswith('0x'+start+'\t')]
    print(fde)
    asm = check_output(['objdump','-dw','-Mintel','--start-address=0x'+start,
                        '--stop-address='+fde.split()[1],node],text=True)
    ins = {l.split(':')[0].strip(): l.split(' <')[0].rstrip()
           for l in asm.splitlines() if l.startswith(' ') and ':' in l}
    for site in sites:
        print(ins[site])
PY
```

Run the following on each revision for the suite logs, combining
stdout and stderr. Suite logs omit blank lines, run counts and dots.
The after log records HEAD before committing
and hashes the tested working file.

```bash
set -eu
s=src/node115-orderbook/src/priority_level.rs
echo 'RE-006 #3915 Linux x86-64 node #115'
git rev-parse HEAD
sha256sum artifacts/node/115/hl-node "$s" src/node115-orderbook/Cargo.lock
rustc +stable -V
cargo +stable -V
grep -nE 'PRIORITY_WINDOW_SECONDS|window_seconds' "$s"
cargo +stable test --offline --locked --quiet --manifest-path src/node115-orderbook/Cargo.toml -- --test-threads=1
```

Run the controls separately in a disposable checkout of the change.

```bash
set -eu
s=src/node115-orderbook/src/priority_level.rs
cp "$s" work/window-good.rs
trap 'cp work/window-good.rs "$s"' EXIT
for v in 0.0 400.0; do
  sed "s/DEFAULT_PRIORITY_WINDOW_SECONDS: f64 = 0.4;/DEFAULT_PRIORITY_WINDOW_SECONDS: f64 = $v;/" work/window-good.rs > "$s"
  grep 'pub const DEFAULT_PRIORITY' "$s"
  if cargo +stable test --offline --locked --quiet --manifest-path src/node115-orderbook/Cargo.toml --lib default_priority_window_expires_at_400_ms; then exit 1; else echo exit=$?; fi
done
```
