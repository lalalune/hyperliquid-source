# RE-002 #18051 — Which bytes reach the RocksDB type-4 helper?

Storage dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at `3e3d08e1ee9e89c72205d75200c93a0b3a97393c`.

## Evidence

The parent packet excludes caller attribution and inputs above 17 bytes.
[Raw trace](trace.txt) joins the caller to the dispatcher and two downstream
tail targets. Addresses are ELF VAs with exclusive ends. The trace records
file offsets, body digests and five indexed .eh_frame extents. The only
E8/E9 byte candidate in .text targeting 0x616bca0 is an instruction at
0x6153860 decoded from its enclosing FDE start. This search excludes indirect
references. Names follow the parent and sibling XXH3 packets.

On normal returns under SysV AMD64, the caller at 0x61537c0 saves ESI,
RDX and RCX into R15D, RBX and R12. Both paths from 0x615382b reach
0x615384c. Write p for RBX and L for R12. The call passes sign-extended
R15B, p and L+1. EBP holds the little-endian u32 at p+L+1 across the
call. Equality at 0x6153867 branches to 0x6154d90.

For type 4 the dispatcher tests n for zero before subtracting one.
Otherwise 0x616bcf7 calls 0x61db650 with p and n-1. The dispatcher
zero-extends p[n-1], multiplies by 0x6b9083d9 in 32 bits and XORs the
low helper word. For a valid contiguous block with room for five trailer
bytes, this implies L payload bytes, one separately mixed byte at p[L],
then four compared bytes. Even L=0 passes n=1. A direct n=0 returns zero.

| Payload L | Dispatcher n | Helper path |
|---|---|---|
| 0–16 | 1–17 | fall through 0x61db65a |
| 17–128 | 18–129 | 0x61db6e0 |
| 129–240 | 130–241 | 0x61db8c0 to 0x61d7dc0 |
| 241 and above | 242 and above | 0x61db6d6 to 0x61d8510 |

## Reproduce

Run from the repository root on Linux with Python 3.12.3 and Capstone 5.0.7.

```sh
p=research/work-items/re-002-node115-checksum-115/type4-block-length-i18051
python3 -B "$p/trace.py" > work/type4-trace.txt
diff -u "$p/trace.txt" work/type4-trace.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Five of five in-memory instruction mutations rejected after digest validation,
including wrong offsets, call displacement and 240-byte bound. No masks.
The scan and selected paths establish argument flow only. Actual files,
runtime selector frequency, exceptional paths, helper arithmetic equivalence
and Rust build identity remain open. No target execution, new compiled
windows or gate requested. Next compare the shifted boundaries with
independent library vectors and check model packet compatibility.
