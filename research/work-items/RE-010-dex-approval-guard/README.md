# RE-010 #3920 · DEX approval guard at 0x4527670

Does the DEX arm of user admission actually consult two representations of the
same approval table? This packet covers one previously unattributed dex-registry
FDE in Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `73554a0fc5dfef8d45202e6e06b6f009c626c443`. Source is the MIT Rust
probe in this packet. Its error layout borrows from the RE-007 name guard.
The verifier uses ELF helpers from the RE-007 charge packet.

## Evidence

All addresses are linked ELF VAs. The DEX arm identified in
[admission-user-class](../RE-010-node115-admission-user-class/README.md)
copies 20 bytes and calls through 0x64e7a90 at 0x2c20853. The relative
relocation points to 0x4527670. Its entire .eh_frame range ends at
0x4527821 exclusive (file offset 0x4526670, length 433). This routine
implements the lookup and guard itself. The caller selects the user class.
Hence the allocation to dex-registry.

* 0x4527686 compares the index to vector length. Out of range reaches
  0x45277d8 with tag 0x156 and the clearinghouses.rs 11:29 Location.
  In range, the stride is 0x510. The eager error drop calls 0x44e0810.
* At 0x45276b4 the signed overflow case for zero minus field +0x378
  bypasses lookup. The other bypass is +0x408 equal to i64::MIN + 1.
  Both store one at result +2 and tag 0x1a2 at +0.
* For +0x408 equal to i64::MIN, 0x452772e calls 0x35bea90 on a non-null
  root. A hit selects node +0xe8 + 2 times index. Otherwise 0x4527758
  calls 0x455ada0, checks the index against length and wraps head plus
  index by capacity. That path selects base + 22 times slot + 20.
* Both paths load the same byte at 0x45277a3. Missing keys and byte 2
  return 0x19d. When the incoming flag is zero and the low bit is set the
  result is 0x120. Success reloads the absent-table test at 0x45277cc.
  The probe models this as an optional boolean, with a second opaque byte.
  Approval and reducing are inferred names. Cell models aliasing and
  preserves the reload. Original types and validity of other byte values
  are unknown.

## Implementation and comparison

[Offline results](offline.log) and [complete comparison](census.json) cover
two fresh object builds, identical function bytes and RELA records. The
unlinked guard has 394/433 bytes raw equal. All 393 bytes outside ten
four-byte ELF PC32, PLT32 and GOTPCREL operands match. One qualified,
zero raw-equal, zero unmatched over one new first-party window. The verifier
checks the linked destination of every masked operand separately, including
the unwrap and panic GOT entries and the unwind PLT jump slot. It checks
the diagnostic bytes, vtable size/alignment and slot roles, plus target
Location path and coordinates. No placement or other normalization.

The standard VecDeque search also matches (557/577 raw, five memcmp
references). The first exploratory hand-modeled tree helper emitted 835
bytes. With the standard BTreeMap and a second consumer keeping search_tree
out of line, this build emits 242 against 243 at 0x35bea90. There is no
aligned comparison for that helper. Both helpers already have rust-alloc
windows, including separate [tree placement](../RE-002-node115-alloc-vector-link/README.md).
Neither is added here. Full error drop and Debug code, source Location
identity, linked vtable bytes, LSDA/CFI equivalence, helper integration and
a reviewed component denominator remain open. No gate change. Next compare
the tree monomorphization with the prior dependency build's CGU settings.

## Reproduce

Run from repository root with Python 3, pyelftools 0.33 and Linux x86-64
rustc 1.95.0. The probe uses the pinned sysroot only. The compiler flags
and hashes are in the log and census. Only reconstructed tests execute.

```sh
p=research/work-items/RE-010-dex-approval-guard
mkdir -p work/dex
python3 -B "$p/census.py"
rustc +1.95.0 --edition=2021 --test "$p/guard.rs" -o work/dex/unit
work/dex/unit --test-threads=1
cargo +1.95.0 test --jobs 5 --offline --locked --manifest-path src/dex-registry/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4527670 --stop-address=0x4527821 artifacts/node/115/hl-node
```

Three tests cover the two representations, both bypasses, missing keys,
restricted and reducing cases and the first invalid index. All 43 component
tests passed. Mutating one bit in each of 393 unmasked bytes fails the
comparison. Each of 40 displacement mutations passes that mask and fails
destination verification. Dropping one RELA or truncating the body fails.
