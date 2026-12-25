# RE-002 #11389 · What does the address group ring compare?

Foundation / rust-alloc, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e34e06e9ad9ac4749d3e3cadcfc6e8cda10c2e8e. Static linked ELF VAs.

## Evidence

The catalogue calls node115-fde-twin-2ee0350 a twin of 0x4554ae0
with unverified destinations. Here the actual caller at 0x2f10764
searches state+248, tests the low result bit and checks the returned
index against length at state+272. After wrapping it scales by 104,
adds 24 and reads the nested collection at value+24. The sibling
filter at 0x2f1092b consumes that collection. These offsets motivate
ring.rs. The byte vector, opaque tail and member fields model sizes,
not source names or a unique type. No exchange attribution assumed.

## Implementation and comparison

The independently compiled VecDeque search matches 435/455 raw and
455/455 placed over [0x2ee0350,0x2ee0517), FDE 0xda2e10. All five
R_X86_64_GOTPCREL fields use 0x64dfb50 - 4 - P. Each target call
independently resolves there and GLOB_DAT names memcmp@GLIBC_2.2.5.
No masks. Dynamic implementation selection remains open. Two fresh
object builds agree. Every single-byte flip and field omission fails.
Stride 112 differs at six positions and reverse order gives 433 bytes.
Tests compare hits and insertion indices against odd-number keys at
all lengths and head shifts 0..32. Only rebuilt Rust tests execute.

## Reproduce

Run from repository root on Linux x86-64 with rustc 1.95.0,
Python 3.12, Capstone 5.0.7 and binutils 2.42. Commands, raw bytes,
hashes and offline results are in offline.log.

    make fde-index
    p=research/work-items/RE-002-node115-i11389-a/take-88-address-ring
    python3 "$p/check.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Results and limitations

Controller can annotate the existing twin with five resolved imports
and this caller. No additional window or gate. The tree branch, full
caller, unwind bytes and original value types remain open. Next check
which return value is selected on a ring miss.
