# RE-012 #3921 · L4 direct-buffer timestamp

Component info-api, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 9c91714319. All addresses are original ELF VAs, ends exclusive.
Static only. One rmp-serde 1.3.0 specialization, counted as vendored-crates.
No gate change.

## Evidence

[The earlier direct integer observation](../RE-012-snapshot-direct-named-integer-115/)
identified the wrapper. At 0x25de187 the 1,401-byte order encoder
0x25ddf30 loads RDX from +120 in the 168-byte order. The ten bytes
setting up the arguments of its call at 0x25de191 agree with the setup
before offset +0x1f0 in the rebuilt 1,190-byte caller. Its RELA names
the compared SerializeStruct::serialize_field. The caller remains unmatched.

In 0x260f980..0x260fa78 a zero byte at writer offset 27 bypasses the key.
Otherwise a full buffer takes the reserve-one call at 0x260fa2d before
writing 0xa9. At most eight remaining bytes takes reserve-nine at
0x260fa60. Nine bytes fit without that call. The immediate at +60 and
the byte at +76 spell timestamp. At 0x260f9e2 both paths call write_uint.
A returned first word of 2 selects the high-bit tag plus four. Other
returns copy both words behind the high-bit tag. No vtable call observed.
The separate fallible writer at 0x260f880 has its own
[comparison](../RE-002-i3929-timestamp-field/).

## Implementation and comparison

[build.sh](build.sh) combines the locked L4 serializer workspace from
RE-006-i3921-l4-snapshot-serialize with the 16-field order projection
from RE-002-node115-rmp-collection-fields, using a derived u64 Timestamp
newtype. This is an inference about specialization. Other fields, including
price formatting and optional payloads, remain projections. No dependency
or lock change. The release profile uses ThinLTO, opt-level 3, overflow
checks and five RMP codegen units. Neither build is run.

[census.py](census.py) follows the compiled symbols through three helpers.
Each STT_FUNC fills a section and matches a complete FDE extent.
Only actual four-byte PLT32 and GOTPCREL fields are placed, using the
destination or slot VA minus field VA minus four.

| VA | Role | Raw equal | Fields | Placed equal |
|---|---|---:|---:|---:|
| 0x260f980 | New field | 236/248 | 3 | 248/248 |
| 0x25e9f10 | write_uint | 865/901 | 9 | 901/901 |
| 0x231e050 | reserve | 130/142 | 3 | 142/142 |
| 0x231dc90 | finish_grow | 217/233 | 4 | 233/233 |

Only the first row is registered. Each of the nine write_uint reserve calls
binds to the same compiled symbol as both field reserve calls. All four
CIEs and FDEs agree after frame placement with no LSDAs. The new FDE
at 0xd2eec8 spans 52 bytes and its CIE at 0xca6ed8 spans 24.
[census.json](census.json) records the bytes, source hashes, calls,
and five dynamic relative bindings for the allocator and error slots.
Their destinations 0x6355830, 0x141e264, 0x635a790, 0x635a7a0 and
0x63577f0 remain outside this build comparison.

The field is unique among 98 single-start FDEs of this length. Each of
236 individual non-field flips and every shifted destination breaks
equality. Replacing timestamp with timestamq changes only +76, from
112 to 113. [offline.log](offline.log) records both builds. All ten
RMP object pairs agree. The executable as a whole is unmeasured.

## Reproduce

Run at repository root with fresh directories. Cargo needs the locked
dependencies locally. The inherited unused import warning is benign.

```bash
set -eu
p=research/work-items/RE-012-info-l4-timestamp-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
for x in A B; do bash "$p/build.sh" "work/i156/$x"; done
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import platform,capstone,elftools;print(platform.system(), platform.machine(), platform.python_version(), capstone.__version__, elftools.__version__)'
sha256sum artifacts/node/115/hl-node
for x in A B; do
 d=work/i156/$x
 python3 -B "$p/census.py" "$d"
 (cd "$d" && sha256sum {normal,key}/{lib.rs,*.o})
done
for f in work/i156/A/{normal,key}/{lib.rs,*.o}; do
 cmp "$f" "work/i156/B/${f#work/i156/A/}"
done
echo "All ten object pairs agree."
```

Use `python3 -B "$p/census.py" work/i156/A --register` followed by
`make catalogue` for registration. Next compare the call to the
children writer 0x260fa80 and the 192-byte body under the same build.
The component denominator and integrated data identity remain open.
