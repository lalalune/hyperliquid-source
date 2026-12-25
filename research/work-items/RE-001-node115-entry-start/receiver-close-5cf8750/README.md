# RE-001 #3929 · Which callbacks survive receiver close?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e640d27065b6e198c0e5ab925b3a8ab660f7132f.

## Replay at repository root

```sh
d=research/work-items/RE-001-node115-entry-start/receiver-close-5cf8750
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/receiver.log && cmp work/receiver.log "$d/offline.txt"
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, readelf 2.42,
rustc 1.95.0 --edition=2021 --crate-type=cdylib -O --emit=obj receiver.rs
twice plus --edition=2021 --test receiver.rs. No Cargo dependencies.
Only synthetic Rust tests run. The prior driver-callback replay must match.

## Evidence and comparison

The earlier packet showed the sender-side notification. The catalogue
identifies this separate FDE [0x5cf8750,0x5cf880e) as blocking shutdown
Receiver drop. Its successful CAS sets bit 2. The old state selects
both operations even if bit 2 was already set. With mask 8 present
and mask 2 absent, 0x5cf8794 invokes table +16 on data at inner+24.
With mask 1 present and mask 2 absent it clears mask 1 before invoking
table +24 on data at inner+40. With mask 2 set only byte +56 is cleared.

Both calls unwind to 0x5cf87e6. Failure of the first leaves mask 1
for the finalizer. Normal and exceptional paths reload the optional
pointer and use RELATIVE 0x64e17e8 to reach the same 0x5ce84d0
as the sender on final decrement. This establishes shared code and
compatible layout. It does not identify a particular allocation.

offline.txt records 178/190 raw, 190/190 placed after four relocations,
32/32 LSDA bytes, zero masks and 222 one-bit corruption checks.
The mock finalizer records invocation only. Null and 96 non-null cases
check flags, byte width, callback selection, failures and counts.
Assume live aligned owned slots and valid tables. No concurrency proof,
concrete table installation, unique source ordering or integrated build.
Already covered by node115-tokio-scheduler-5cf8750. No registration or
gate requested. Base make verify and catalogue-check passed. Next check
the caller's cleanup when driver shutdown fails.
