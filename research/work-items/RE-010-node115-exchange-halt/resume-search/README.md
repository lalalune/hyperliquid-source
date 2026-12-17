# RE-010 #3920 HIP-3 resume search and candidate rejection

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source baseline 49544a6dfe177df7be0ea829752b8b419f0ebd8e.
Which helper validates path candidates when a successful removal forces
the summary at 0x64f01c0?

## Reproduce

From repository root with fresh work paths

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-search
for i in C D; do
  python3 -B "$q/check.py" resume-search-$i >work/search-$i.log &&
    cmp "$q/offline.log" work/search-$i.log || exit 1
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Both runs produced [identical output](offline.log) including flags,
versions, complete raw initializer comparisons, FDEs and relocation
records via [resume-arguments](../resume-arguments/). Only rebuilt
Rust executes. No added dependencies or masks.

The initializer at ELF VA 0x1568de0 checks for two leading hyphens,
then distinguishes lengths up to 6, 7–20, 21–69 and at least 70.
The vector paths compare offsets 0 and 4 against repeated slash and m
at 0x451b60 and 0x451b70. Twelve RIP operands match the two rebuilt
constant values and multiplicities. The literal at 0x4676f2 is /cham/.
The LEA selects its last five bytes, consistent with the source
six-byte section and PC32 addend -3. Four unrolled masks, a single-block
loop and an overlapping final block feed 0x156b230. The helper returns
false when ECX already indicates success. Otherwise it scans EDX bits
and checks the suffix from candidate +1. This explains why a slash and
m alone do not trigger the path rewrite.

## Implementation and limitations

Previously unresolved, all six target calls now resolve to the same
241/241 raw Rust core FDE, also referenced by six PLT32 relocations in
the source initializer. A changed helper branch fails identity.
288 synthetic argv cases through both rebuilt layouts passed, including
decoys, boundary offsets and altered suffixes. The initializer itself
remains unequal at 2202 versus 2364 bytes. The two sets of calls are
compared by destination and count only. No runtime or exhaustive path
claim. Existing node115-w13-mono-156b230 covers this dependency.
No registration or gate requested. Next evaluate ThinLTO allocator,
format and iterator drop edges in the same initializer.
