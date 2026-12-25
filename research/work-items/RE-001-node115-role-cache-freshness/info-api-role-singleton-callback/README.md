# RE-012 #3921 Info API auxiliary guard singleton callback

Component info-api. Linux x86-64 #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1728639faaef624aea4aea0a2fd08c0093a40277. Independent MIT
projection, Rust sysroot and licensed allocator. No node execution.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, GNU binutils 2.42,
rustc 1.95.0. Static only. Reuse both locked offline tikv-jemallocator
0.6.0 builds or prepare them with the loop.

```sh
set -eo pipefail
d=research/work-items/RE-001-node115-role-cache-freshness
for i in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$i; done
q=$d/info-api-role-singleton-callback
python3 -B "$q/check.py" work/midec25{1,2} | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Test results: prior removal replay and manifest passed after synchronization.
make verify passed (17916 manifests). make catalogue-check reported stale
research/catalogue/components.json on this base.
Runtime logs: offline.log records digest, tools, FDEs, compiler RELA, raw
and placed bodies, target data, both builds and controls.
Proof of change: the previously opaque 0x64e10a0 callback on both
0x4e50dc4 and 0x4e514a7 now has a complete comparison. ELF VAs.
Text subtracts 4096 for file offsets, data.rel.ro subtracts 8192,
format templates and LSDA use identity mapping.

## Implementation and comparison

Guard projects 48 bytes. The callback takes pointer/length at +24
then +8 as the two arguments to the template at 0x440f12. The result
is group::value. Names and string lifetimes are inferred. A byte CAS
at 0x64ffe60 acquires the lock or enters the slow path with the None
niche. Removal receives +8 from the lock base and the composed key.
Both outcomes release the lock before freeing the string or panicking.
On unwind from removal the guard also releases the lock. The panic
template at 0x44f190 reports Singleton never created with the key.
The target location at 0x63fe408 identifies base/src/singleton_set.rs
line 46 column 13. Both templates match the compiler data. The source
location differs and is logged separately.

Two opt2 builds, complete FDEs and complete compiler functions.
Apply S+A-P only at compiler RELA fields, no masking. The key set
uses addend +4 for the eight-byte interior offset, others -4.
CFA operations agree excluding nops and displayed addresses.
Callback exception table matches all 40 bytes at 0x17b050.

| ELF interval, end exclusive | Raw | Placed |
|---|---:|---:|
| 0x1570bf0..0x1570d4b | 252/347 | 347/347 |
| 0x15ebba0..0x15ebbb3 | 15/19 | 19/19 |
| 0x155c6e0..0x155c6f4 | 16/20 | 20/20 |
| 0x153aa70..0x153abaa | 303/314 | 314/314 |

The last row repeats the previous comparison with the actual local
callee in this object. Extra take and another instantiations prevent
specialization. Initial explicit drops produced a 349-byte callback
with an extra landing jump. A temporary guard in the condition
reproduced the target cleanup. Plain Display for &str placed only
16/19 bytes because it forwarded to str Display. Explicit Formatter
padding yields both matching adapters. Reversing the arguments keeps
347 bytes but changes the initial loads. All 700 single-position
low-bit changes fail equality.

## Results and limitations

Controller candidates are the first three rows only, 386 bytes.
The adapters are shared formatting projections. Check dependency
attribution before registration. External slow lock and unlock are
ABI assumptions. The static object assumes successful indefinite
acquisition on return. Neither initializer identity, actual lock
implementation, Formatter::pad body, occupied-entry removal, CIE,
panic location equivalence nor integrated execution is established.
No gate. Next resolve the distinct 224-byte helper at 0x156eeb0
through the outlined tree operation at 0x149dfc0.
