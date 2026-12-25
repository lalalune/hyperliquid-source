# RE-012 #3921 Info API role auxiliary boxed payload cleanup

Component info-api, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5057682f2016054630aff3badc3a00420f21b563. MIT projection with
Rust sysroot and licensed tikv-jemallocator 0.6.0 from the existing lock.

## Reproduce

Linux x86-64, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0.
From the repository root with locked offline dependencies, reuse the two
builds from info-api-role-aux-buffers or create them as follows.

```sh
d=research/work-items/RE-001-node115-role-cache-freshness
for n in 1 2; do bash "$d/info-api-role-teardown/build.sh" work/midec25$n; done
q=$d/info-api-role-aux-box
bash "$q/check.sh" work/midec251 work/midec252 | cmp - "$q/offline.log"
sha256sum -c "$q/MANIFEST.sha256"
```

## Evidence

Change types: non-ui
Runtime logs: offline.log contains body bytes, exception metadata,
caller edges, all compiler references and both build outcomes.
Test results: base make doctor and make verify passed. Static only.
Base make catalogue-check reported stale research/catalogue/components.json.
Proof of change: sibling aux-buffers stopped at the nested field call.
Here the complete caller FDE at ELF VA 0x5a39fb0..0x5a3a14e and
six LSDA regions at 0x3e448c distinguish three cleanup paths.
Text offsets subtract 4096, exception sections use identity mapping.

Failure at 0x5a39fc2 first calls 0x4ecfce0 with +0x280.
Failure at 0x5a3a046 skips that call. Both reach 0x5a3a134,
load the first two words into rdi and rsi and invoke 0x5a47670.
Another unwind there enters 0x5a3a148. Ordinary inline dispatch
at 0x5a3a0a2 has its own landing pad at 0x5a3a0eb, which checks
size and releases storage without repeating dispatch.

## Implementation and comparison

payload.rs transfers ownership of a boxed trait object. A null drop
slot skips the indirect call. Zero size skips storage release even
when the drop slot is populated. For nonzero size the alignment flag
is log2(alignment) when alignment exceeds size or 16, otherwise zero.
This assumes valid Rust layouts. The concrete trait remains unknown.

The default -O one-CGU object measures 99 bytes against 130, with a
separate Box drop call on unwind. The sibling comparator runs from a
temporary copy with only LLVM's cold callsite inlining threshold raised
to 1000. Both builds then match the full 0x5a47670..0x5a476f2 FDE,
121/130 raw and 130/130 placed. One normalized-only body. Apply
S+A-P to two sdallocx GOT references and one unwind PLT reference.
No masks. Both builds match the 12-byte LSDA at 0x3e5dec and decoded
CFA operations excluding nops and PC display. Substituting Box<u64>
gives 13 bytes. Each shifted reference and 130 individual bit
corruptions fail equality.

## Results and limitations

Controller candidate for shared Rust Box drop glue only. No claim of
original compiler options, concrete vtable, dynamic destructor identity,
allocator internals or complete CIE equivalence. No gate requested.
Next resolve whether the row failure at 0x5a3a046 releases table
storage inside the row helper or leaves it outstanding.
