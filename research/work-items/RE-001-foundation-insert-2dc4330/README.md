# RE-001 #3906 foundation — inline L1Map insert at 0x2dc4330 and 0x2dbf9f0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree b20e882b0f. Can insert with a zero-sized value account for
0x2dc4330, including both bounds checks? **Three rejected builds over
two distinct FDEs.** Neither is registered. No gate change.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python,
Capstone, pyelftools and binutils. Use fresh directories.

```sh
p=research/work-items/RE-001-foundation-insert-2dc4330
bash "$p/build.sh" work/unit1
bash "$p/build.sh" work/unit2
python3 "$p/verify.py" work/unit1 work/unit2 >work/unit.log
cmp work/unit.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2dc4330 --stop-address=0x2dc4714 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dbf9f0 --stop-address=0x2dbff2e artifacts/node/115/hl-node
```

build.sh imports MIT code from RE-001-node115-foundation-l1map-insert-calls
and the allocator model from RE-001-foundation-entry-2dba5e0. The split
variant specializes the control flow of VacantEntry::insert in the temporary
copy. No Cargo dependencies. The linker permits unresolved allocator symbols
to drive ThinLTO. Never run the outputs. The comparison uses saved ELF
objects only. The offline log records versions, source and body hashes,
relocation fields and LSDA bytes. Each mode reproduces across both builds.

## Observations

ELF VAs. The .text FDE at 0x11a5284 covers [0x2dc4330,0x2dc4714).
The call at 0x28b1505 decodes from 0x28b02b0. The caller passes two
16-byte chunks through a pointer. Within the callee, +0x209 passes 32
to memcmp through rbp, loaded from 0x64dfb50 at +0x1d3. The tree key
cursor advances by 32 at +0x223. The occupied return sets al to one.
On a miss, +0x33f calls 0x26d7cf0 or +0x378 calls 0x24c06d0.
The former checks a null result tag before testing an index against the
length at +0x18. The latter retrieves the index from rbx and checks
that same length. Equality fails both checks. Both failures reach
+0x3ac, referring to the diagnostic at 0x642faf0 for
base/src/l1_map/entry.rs:64:17. See RE-001-node115-loc-edge-2dc46e3.

The separate FDE at 0x11a4e40 covers [0x2dbf9f0,0x2dbff2e).
Calls at 0x2b9116f and 0x2c14944 decode from 0x2b91050 and 0x2c143d0.
At +0x2e8 a ring index scales by 56 and +0x2f0 advances 20 bytes.
The tree compares 20 bytes and steps by 20 at +0x3de. The occupied
path exchanges 36 bytes at +0x42a..+0x459. The vacant path stores
byte 2 at result offset 12 (+0x4cd). See RE-001-node115-loc-edge-2dbfeda.

## Interpretation and comparison

The first layout models a 32-byte key and unit value, returning Option<()>.
The second uses a 20-byte key and a 36-byte, four-aligned record with
a bool at +12. This supplies a niche for None. Neither interpretation
establishes nominal types or field meanings.

* Unit builds to 996 bytes, 721 raw equal. Its 24-byte LSDA matches.
  The target call operand at +0x340 corresponds to a PLT32 at +0x346.
  Even equal length and LSDA do not justify a shared relocation mask.
* Splitting the vacant arms builds to 993 bytes. The two call operands
  now agree in position. The target alone has `mov rax,rbx` at +0x37d.
  Pairing the other 218 instructions in order gives identical mnemonics
  and sizes and consistent destinations for 24 local branches. Four
  register choices differ. This diagnostic treats calls and RIP operands
  separately. It does not modify either body. The LSDA differs as well.
  Both target bounds branches reject a short or extended instruction
  and each of 16 individual bit flips.
* Record builds to 1,339 versus 1,342 bytes. The stack layout diverges
  during tree demotion. Its LSDA also differs. No aligned score for
  either unequal extent.

No masks, placement, or helper credit. The log pairs original target
operands and object relocations in encounter order for inspection only.
Each RELA is four bytes with addend -4. Callees, data identity, CIE/CFI,
personality bindings, vtables, other instances and whole ELF remain open.
Next test whether borrowing the vacant row through a shared helper preserves
the two distinct bounds branches while giving both paths the same index register.
