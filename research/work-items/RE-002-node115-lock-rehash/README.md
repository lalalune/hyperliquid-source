# RE-002 • Rehash callbacks for the lock name table

Foundation utilities, #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This follows the reserve call from the [registry constructor](../RE-001-node115-lock-registry/README.md)
to the callbacks used when the existing buckets can be reused.

## Native evidence

The constructor passes the table at `0x64f0138`, eight bytes into the names
lock, and one additional entry to `0x1559e80` through slot `0x64e1080`.
After checking addition for overflow, `0x1559ed3` branches to the in-place
path when the requested total is at most half the capacity. At `0x1559f08`
and `0x1559f0f` the code loads the hash and destructor addresses into RDX
and R8. It puts the 56-byte bucket size in ECX and calls `0x1542df0`.

The latter saves the hash callback at `rsp+8` and calls it at `0x1542eea`.
Its FDE selects the exception table at `0x17940c`. The decoded interval
`[0x1542ee0, 0x1542eee)` has action zero and points to `0x1543063`.
The landing pad calls `0x154eee0` with the table, row destructor and stride
saved at `rsp+0x10`, `rsp+0x18` and `rsp+0x20`. The guard clears control
bytes before calling the destructor and decrements the item count afterward.
The destructor skips zero capacity, otherwise passing the string pointer
and capacity at +40 and +32 to the sized deallocator.

## Compiler evidence

The [probe](probe.rs) includes the existing clean-room registry harness.
It retains a pointer to the compiler-generated destructor for
`(LockIdRef, String)`. Both builds use the [formatter lockfile](../RE-001-node115-lock-name/Cargo.lock)
and [dependency notices](../RE-001-node115-lock-name/licenses), rustc 1.95.0,
opt-level 3, one probe codegen unit, overflow checks off, PIE and ThinLTO.
The exposed build adds `-C link-dead-code=yes` to retain the standard library's
map specializations. No captured executable runs.

| Whole FDE | Probe build | Raw equal | Equal outside relocations |
| --- | --- | ---: | ---: |
| `0x154d280` bucket destructor | normal | 18/22 | 18/18 |
| `0x154eee0` rehash scope guard | exposed | 182/182 | 182/182 |
| `0x155b8b0` bucket hash callback | exposed | 431/431 | 431/431 |

The single excluded field is the destructor's four-byte GOTPCREL displacement
at +17. It resolves through `0x64df4a0` to `0x635de30` for `_rjem_sdallocx`.
All three CIEs and CFI programs match. A second compiler symbol for the hash
shim has identical bytes and counts once with the closure. These are three
dependency windows under `rust-std` because the reproducer uses the sysroot
HashMap implementation. Exact upstream package identity remains open.

The [report](comparison.json) retains the two source symbols, the three
whole-body results, the exception table and the native caller instructions.
Changing the 20-bit rotation to 26 changes a non-relocation byte. Moving the
landing pad to `0x1543062` fails the exception-table check.

## Remaining differences

The [exposed reserve candidate](reserve.bin) has 1,405 bytes versus 1,446
in the target. The [inner rehash candidate](inner.bin) has 679 versus 654.
The latter target was already compared in the earlier dependency census.
Neither is added here. The evidence covers one static cleanup edge. It
does not establish that hashing this key can panic. Registration and the
resizing path remain open. No full-scope gate changes.

## Offline replay

Use the cached locked packages, rustc 1.95.0 and Capstone (tested with 5.0.7).

```sh
p=research/work-items/RE-002-node115-lock-rehash
python3 -B "$p/rebuild.py" work/lock-rehash-replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

See the [offline transcript](replay.txt) for both runs and [compiler
bytes](bodies.bin) for the three complete symbols in table order.
