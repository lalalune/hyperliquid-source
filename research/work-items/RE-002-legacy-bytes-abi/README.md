# RE-002 · Which Bytes destructor ABI fits 0x1431c20?

Issues #11387 and #3929. Foundation, vendored-crates. Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 9cff7675d4. The old [same-extent candidate](../RE-002-i3929-harness-same-extent-census/)
missed eight fixed bytes in the legacy transaction RLP decoder. Its
comparison remains in the registry under prior_candidate.

## Reproduce

Use the repository root on Linux x86-64, Rust 1.95.0, the locked Cargo
inputs in the local cache, and the Python packages listed in offline.log.

```sh
p=research/work-items/RE-002-legacy-bytes-abi
bash "$p/build.sh" c
bash "$p/build.sh" d
python3 "$p/legacy.py"
python3 "$p/legacy.py" --replay
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The first two builds require unused directories. The initial capture used
legacy.py --write. Normal mode checks both independent object extractions
against the committed records. Replay uses the node and stored bytes.
The probe takes only a function pointer to the public decoder. No signing,
runtime input or execution of the probe or node. The manifest selects
alloy-consensus 2.1.1 with std, release opt-level 3, overflow checks,
ThinLTO and default release CGU partitioning. Cargo uses --offline --locked
and five jobs. The two locks differ only in the bytes version and checksum.

## Observed result

Calls at 0x22defe9 and 0x22df06a within the 0x22def80 FDE, and at
0x5ae62bd and 0x5ae633e within 0x5ae6250, use slot 0x64df950. Its
relative relocation points at the complete FDE [0x1431c20,0x1432056).
Both STT_FUNCs are 1078 bytes. Exclude only ten four-byte compiler
relocations. The older build matches CFI after trimming zero padding and
all 48 LSDA bytes. Shifting one byte, flipping the first bit or omitting
the first relocation fails qualification.

| bytes release | Raw equal | Fixed equal | Argument passed in rdi |
| --- | ---: | ---: | --- |
| 1.11.1 | 1041/1078 | 1038/1038 | address of stack field |
| 1.12.2 | 1033/1078 | 1030/1038 | contents of stack field |

Both indirect calls use vtable offset 0x20 at 0x1431ff9 and 0x1432045.
The target forms the address at rsp+0x148 with LEA at 0x1431fd9 and
0x1432035. The 1.12.2 object loads the pointer with MOV at corresponding
VAs 0x1431fd9 and 0x1432025, reordering two loads on the unwind path.
The observed difference matches the change in bytes/src/bytes.rs from
a mutable reference to the atomic pointer to a raw pointer argument.
The negative reproduces all eight failed offsets of the earlier candidate.
This discriminates the two public builds. It does not identify a unique
release among other versions and forks with compatible cleanup conventions.

## Field decoder and allocator control

Field +347 reaches 0x14313f0 via slot 0x64df940. Under the default
allocator the compiled field decoder is 2052 versus 2093 bytes for
both releases. With the same 1.11.1 lock and the repository jemalloc ABI
model as global allocator, the caller still qualifies. The field decoder
now matches the whole FDE [0x14313f0,0x1431c1d) with 2033/2093 raw bytes,
2029/2029 fixed bytes after 16 four-byte relocations, matching CFI and
no LSDA. The allocation field +1294 resolves to 0x6355830. The additional
allocation error edge at +2089 reaches 0x141e264. Register this paired
build only. The model establishes code generation at the call site.
It cannot select a specific allocator release or linked implementation.

The field decoder also reaches the already registered u64 reader
at 0x1432d50, TxKind reader at 0x14503b0 and Bytes conversion at
0x161cc70. The first two qualify under all three builds. The conversion
matches 186/222 raw and 186/186 fixed bytes with 1.11.1 under both
allocator choices. The 1.12.2 body grows to 225 bytes. This independent
edge supports the same version choice as the two destructor calls.
No helper receives duplicate credit.

Caller field +575 reaches 0x1436430, whose 860-byte decode_rlp_vrs qualifies
with 840 fixed bytes under both versions and both allocator choices.
Its existing registration is unchanged. Two caller panic descriptors
agree on alloy-consensus/src/transaction/legacy.rs at 208:12 and 211:22.
The compiler uses a versioned registry path and the node a z_vendor path.
The two indirect calls establish the calling convention only. Their
dynamic destinations, transitive callees, memcpy, panic, unwind and
transitive data remain open. No acceptance gate is requested. Which bytes releases
prior to 1.11.1 share both the conversion and drop ABI?
