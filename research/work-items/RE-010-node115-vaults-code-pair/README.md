# RE-010 #3925 · Subaccount label comparison and Rust case conversions

Vaults uses the Rust alloc dependency in Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. Static only.
New analysis is MIT. The two compiler sections come from the public Rust
1.95.0 sysroot under its upstream license.

Can we place the nine unresolved operands in the lowercase routine used
by the [rename comparison](../RE-010-i3925-vaults-rename-exits/) without
reading them from the target? The companion uppercase routine in the
same codegen unit tests the same constant placement independently.

| Complete ELF VA range, exclusive end | Previous equal bytes | Equal now | New fields |
| --- | ---: | ---: | ---: |
| lowercase 0x141cc40..0x141d8e1 | 3197 | 3233 | 9 |
| uppercase 0x141d8f0..0x141e077 | 1915 | 1927 | 3 |

## Evidence

The 425-byte validator at 0x366b350 calls through GOT slot 0x64df650 at
0x366b388. Two loads into R12 at 0x366b3d6 and 0x366b400 reference that
slot. The loop calls R12 at 0x366b423. Its R_X86_64_RELATIVE addend is
0x141cc40. Uppercase is a companion comparison only. There is no claim
the validator uses uppercase.

[compiler.json](compiler.json) retains two complete STT_FUNC sections
with all 38 RELA records and the compiler's 16-byte SIMD literals.
[records.json](records.json) binds the target FDEs, disjoint load sites,
new placements and body hashes. The verifier withholds both case
bodies together before resolving the 12 remaining fields.

* The 16 copies of byte 0x9f have a single aligned occurrence in .rodata
  at 0x451530. The 0x19 and 0x20 vectors occur at multiple addresses.
  Three disjoint FDEs contain adjacent MOVDQA loads at 0x165504d,
  0x2e4e5fd and 0x4757100. Each pair picks 0x4522d0 and 0x456a60.
  Sharing these two literal placements across both case routines is
  an inference tested against the withheld bodies.
* Seven PLT32 calls name the same local RawVec reserve helper. Its symbol
  matches the [sysroot comparison](../RE-002-node115-sysroot-call-link/)
  and the complete 114-byte linked helper occurs once at 0x141c980.
* The [lowercase](../RE-002-node115-thinlto-constant-references/) and
  [uppercase](../RE-009-i3910-storage-relocations-wave4/) predecessors
  supply 26 previously placed compiler fields. All other bytes must
  agree with the new compiler output before placement. The new PC32 and
  PLT32 fields receive destination minus four minus field VA. No masks
  remain in either comparison. The controls shift each new binding by
  one byte, flip the first instruction byte and truncate each section.

## Reproduce

Linux x86-64, Python 3.14.10, Cargo and rustc 1.95.0 (59807616e,
LLVM 22.1.2), locked offline cache. The build script copies the
[cleanup harness](../RE-001-i3925-vaults-subaccount-modify-cleanup/)
and adds a call keeping uppercase live. Its release profile uses
opt-level 3, overflow checks, ThinLTO and tikv-jemallocator 0.6.0.
No executable runs. Start in the repository root.

```sh
p=research/work-items/RE-010-node115-vaults-code-pair
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/vaults-code/fresh1
bash "$p/build.sh" work/vaults-code/fresh2
python3 -B "$p/verify.py" work/vaults-code/fresh1/target work/vaults-code/fresh2/target
```

[Offline results](offline.log) compare two separate Cargo targets.
The scratch builds reused dependencies from earlier harness experiments.
Only the extracted functions, relocations and literals are compared
across builds. The full probe executables are outside this claim.

Two existing rust-alloc dependency windows gain 48 raw-equal bytes.
No new compared interval or first-party credit. The finding does not
settle the linked node, Unicode table identity, transitive callees or
unwind metadata. Vaults identity remains open. Next compare the case
lookup tables behind the Unicode helpers.
