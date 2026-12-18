# RE-008 / #3926 · What does the landing pad at 0x2c828ea release?

Consensus residual 0x2c82830, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2d65fbbc2e27abef5b81df19bac953bd982b7eb6. Static comparison only.
The [consensus inventory](../RE-008-node115-consensus-mapped-inventory/inventory.tsv)
brackets the parent. Its caller already belongs to the
[node runtime packet](../RE-012-i3927-node-runtime-first-party-logic-wave11/).
The helper has no independent source attribution. No registration or gate request.

## Reproduce

Linux x86-64, Python 3.11+, pyelftools 0.33, Cargo and rustc 1.95.0
(59807616e, LLVM 22.1.2). From the repository root run

```sh
d=research/work-items/RE-008-node115-server-row-cleanup
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" >work/row-cleanup.log
cmp "$d/offline.log" work/row-cleanup.log
objdump -d -Mintel --start-address=0x2c828ea --stop-address=0x2c82904 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2ca2eb0 --stop-address=0x2ca2f3f artifacts/node/115/hl-node
```

The script uses the locked links-drop harness for tikv-jemallocator.
The probe emits objects only. [Raw log](offline.log) includes two builds,
the negative control, E8 bytes, all RELAs, hashes and complete FDE extents.

## Evidence and comparison

[check.py](check.py) verifies these ELF VA paths including the two calls
per registered caller and the call from each cleanup pad.

| Registered caller | Parent | Cleanup call | Helper FDE, end exclusive |
|---|---|---|---|
| 0x2c95690 | 0x2c82830 | 0x2c828f7 | 0x2ca2eb0..0x2ca2f3f |
| 0x2aaf230 | 0x2a93cb0 | 0x2a93d77 | 0x2abefc0..0x2abf04f |

At 0x2c828ed the parent adds 0xb0 to the saved pointer before the call.
The helper skips negative first words. Otherwise it reads the array at
+8 and count at +16. Each 168-byte row has a release for a nonzero word
at +16 and one for a strictly positive signed word at +120. The indirect
calls use the following pointers at +24 and +128. Zero length skips the
loop. The tail release for nonzero capacity uses capacity times 168.

One independently written Rust specialization matches both copies.
Each is 135/143 raw bytes and 135/135 outside two R_X86_64_GOTPCREL
fields at +40 and +129, addend -4. Resolving both _rjem_sdallocx
references to 0x64df4a0 (RELATIVE 0x635de30) predicts every byte.
Both FDEs have no LSDA. CFI and the allocator implementation remain
unchecked. The placed comparison rejects every single-position low-bit
mutation and one-byte truncation or extension.

[rows.rs](rows.rs) models the fields as String and Option<String>.
They could also be byte vectors. Two empty alternatives alongside the
vector give the observed sign test. With one empty alternative the body
is 159 bytes. This does not establish the original variant count. The
212-byte parents remain unmatched. Can their callers establish who owns
the rows and what the negative tags mean?
