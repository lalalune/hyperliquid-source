# RE-012 #3921 · JSON Value field writers in InfoRequest

Info API on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base f1027c6834 with the existing [owned request model](../RE-001-node115-info-request-owned/).
Static ELF virtual addresses with exclusive ends. These three
serde_json specializations count as vendored dependencies. No gate change.

## Evidence

The previous request build gave 548, 603 and 419 bytes respectively.
In one three-unit ThinLTO build all three functions now match after placement.
Each is the sole match among single-start FDEs of its size.

| Writer | Complete FDE range | Calls | Raw equal | Fields | Placed equal | Candidates |
|---|---|---:|---:|---:|---:|---:|
| Text | 0x26eb830..0x26eba5f | 13 | 500 | 15 | 559 | 38 |
| Optional address | 0x26ebe80..0x26ec0f7 | 2 | 568 | 16 | 631 | 45 |
| Boolean | 0x26ec100..0x26ec2ad | 8 | 390 | 10 | 429 | 52 |

[census.py](census.py) starts at the two rebuilt serializers, 0x273bf30
and 0x273f3b0. Their 11,408 and 682 bytes agree outside 386 and 22
compiler RELAs. The 23 direct calls above bind each destination to one
serialize_field symbol. The preceding RSI and EDX arguments identify
the keys. Every key agrees with the compiler literal at its effective
offset. [census.json](census.json) lists the call sites, lengths and
addresses. No additional credit for either caller.

- At 0x273c8d0 and 0x273d4a3, leader and user select the optional
  address writer. The ordinary map path checks tag 1 at 0x26ebf40.
  Some passes the following 20 bytes, 42 bytes of scratch space and
  a false trim flag through 0x64e4d08 to 0x2eabb50. None skips the
  conversion. The field is present even for None in this model.
- Text handles outPath, coin, dex and venue. At 0x26eb906 a zero
  length skips the value allocation. This still proceeds to insertion.
- The Boolean load at 0x26ec131 precedes the key allocation. Five
  calls come from InfoRequest and three from FileSnapshotRequest.
  Whether a field is omitted is decided by the caller.
- The raw-value path checks a length of 30. The two 16-byte constants
  at 0x4536b0 and 0x455fd0 overlap by two bytes in the reconstructed
  token `$serde_json::private::RawValue`. Error::syntax uses slot
  0x64e0b08 bound to 0x5c54800.

All three ordinary paths call IndexMap::insert_full at 0x2b6cb40 and
skip the Value drop at 0x26ae950 when there is no displaced value.
The prior four-unit control calls the Option drop instead. The
allocator, allocation error and sized release slots bind to 0x6355830,
0x141e264 and 0x635de30. memcpy and _Unwind_Resume remain imports.

## Comparison and controls

[bodies.bin](bodies.bin) stores the three unlinked sections in table
order. Every STT_FUNC fills its section. Only the 41 actual four-byte
PC32, PLT32 and GOTPCREL operands receive destination minus four minus
field VA. All 1,619 bytes then agree. Changing each destination by one
and flipping each of the 1,455 non-field bytes separately breaks equality.
Each single-byte change to the token is detected.

The two 84-byte FDEs at 0x1131d00 and 0x1131da8 agree after CIE and
PC-relative placement. Their 32-byte CIE agrees after placing the
personality reference through 0x64efa28 to 0x5cad7b0. Both 24-byte
exception tables at 0x22fe24 and 0x22fe54 agree. The Boolean writer
has a 72-byte FDE at 0xd461f8 and a 24-byte CIE at 0xca6ed8, with
no LSDA. Both agree after frame placement.

[build.sh](build.sh) uses the batch-10 locked serde 1.0.229 and
serde_json 1.0.151 graph with raw_value. Only optional addresses
use [address.rs](address.rs) and the existing licensed impl-serde
0.4.0 serialize_raw. Retaining the old mandatory-address serializer
keeps that projection separate. Using serialize_raw for both produced
585, 638 and 462 bytes at three units. These choices reproduce
code generation without establishing the original type aliases,
crate graph or flags. Four units give 548, 617 and 416 bytes.
Reducing only the optional payload to 19 bytes changes only byte
+0xe6 from 20 to 19. Both other writers remain identical.

## Reproduce

Run from the repository root with fresh output directories at the
indicated depth. [offline.log](offline.log) contains versions, selected
object hashes and both replays. All eleven machine-code object pairs
agree. The impl-serde archive metadata differed between build paths.
No whole-archive identity is claimed. The linker is suppressed and
neither the probes nor the capture run.

```bash
set -eu
p=research/work-items/RE-012-info-request-fields-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import platform,capstone,elftools;print(platform.system(), platform.machine(), platform.python_version(), capstone.__version__, elftools.__version__)'
ar --version | head -1
sha256sum artifacts/node/115/hl-node
for x in C D; do
    d=work/i155/$x
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d"
done
for f in work/i155/C/{impl_serde.*.o,{fields,split,short}/request.{rs,request*.o}}; do
    cmp "$f" "work/i155/D/${f#work/i155/C/}"
done
echo "All eleven object pairs agree."
```

Registration uses `python3 -B "$p/census.py" work/i155/D --register`
followed by `make catalogue`. No vtable operand identified in these
writers. The full linked helper graph and component denominator remain
open. Next compare the Value cleanup at 0x26ae950 against this build
and resolve the differing callees in its existing twin comparison.
