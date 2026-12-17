# RE-007 #3916 · MessagePack pair writer at 0x2290d80

Risk research allocation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference e1809c5c0c. Can serde's tuple implementation reproduce the
caller of [the lower MarginTable writer](../RE-007-i3916-risk-table-writer-cfg/)?
One new relocation-qualified dependency window. No gate change.

## Replay

From the checkout root on Linux x86-64 with Rust 1.95.0, Python 3.12,
pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42 run

```sh
p=research/work-items/RE-007-risk-margin-pair
python3 -B "$p/verify.py" --variants
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -dw -Mintel --start-address=0x2290d80 --stop-address=0x2290ec0 artifacts/node/115/hl-node
```

Initial export used `--variants --write` with stdout saved in [offline.log](offline.log).
Register using `python3 -B "$p/register.py"` and `make catalogue`.
The verifier builds temporary copies under work/ with empty Cargo homes,
the existing [risk crate](../../../src/node115-risk-margin-table-serde/) and
its lock, offline, 16 CGUs, ThinLTO, optimization level 3 and overflow checks.
It retains object code before linking. No captured code runs.

## Observations

The ELF VA range [0x2290d80,0x2290ec0) is one complete FDE, file
[0x228fd80,0x228fec0). Full decoding of [0x2231320,0x2231767) and
[0x2238170,0x22384af) finds calls at 0x22315ae, 0x22382eb and 0x2238385.
These are bounded caller checks. At +35 the code tests serializer byte
+0x1c against 2. Equality leads to the array header call with length 2.
Otherwise it writes 0x92 directly, branching on full capacity to the
reserve path at +287. The paths converge at +173 with a 32-bit load into
EDX. The two early failures share +239. The table failure at +257 copies
24 bytes, skipping the finalizer. No indirect call or RIP-relative data
reference appears in this body.

| RELA offset | Target VA | Inferred role | Object / target bytes |
| ---: | --- | --- | ---: |
| 84 | 0x25e7c10 | array length | 291 / 291 |
| 184 | 0x25e9f10 | unsigned key | 926 / 901 |
| 210 | 0x274e900 | MarginTable | 1257 / 1263 |
| 233 | 0x22999e0 | tuple end | 330 / 324 |
| 307 | 0x231e050 | reserve | 142 / 142 |

## Inference and comparison

[collect.rs](collect.rs) instantiates a sequence over a borrowed ordered map.
This produces serde_core 1.0.229 Serialize for (&u32, &MarginTable) using
rmp-serde 1.3.0 and rmp 0.8.14. The tuple signature and destination roles
are supported by the object symbols and node calls. The outer collection
type and original compiler settings remain unproven.

The unchanged dependencies give 1,158 bytes. Keeping Tuple::end out of
line gives 376. For the final build the temporary rmp copy exposes its
original array-length routine through two inline policies. The initial
known-length tuple header inlines it. Byte-mode fallback uses an out-of-line
call after OnlyBytes rejects the u32. These are build choices. The algorithm
and vendored files in the checkout are unchanged.

[records.json](records.json) records the five actual R_X86_64_PLT32 fields,
each four bytes with addend -4. The verifier checks their symbols (including
a local section reference), instruction boundaries, target destinations and
callee extents. Two clean builds reproduce [pair.bin](pair.bin), the whole
320-byte STT_FUNC. 306 raw bytes agree and all 300 bytes outside the fields
agree. All 14 interpreted CFI rows agree and the target FDE has no LSDA.
Controls reject each redirected call, a missing field, changed addend,
truncation, and mutations of the mode, marker, key load, branch and reserve path.

This counts only the lower pair as a vendored dependency. The upper copy
and the callees receive no credit here. Equal sizes alone establish no
helper identity. Three helper sizes differ in this build. Raw unwind encoding,
transitive data and vtables, link layout and runtime behavior remain open.
Next check whether the two incoming functions use the same iterator and
serializer specialization.
