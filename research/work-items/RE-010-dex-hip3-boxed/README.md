# RE-010 #3920 · Boxed Hip3Schema seed at 0x4e17580

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2a5184fc81. Static ELF VAs with exclusive ends. One serde_core
dependency comparison, no first-party credit or gate change.

## Evidence

The [visitor](../RE-010-dex-hip3-visitor/) has a call at 0x483998e
to this [seed](../RE-010-dex-hip3-seed/). The [first field](../RE-010-dex-hip3-first/)
rules out the edge on ordinary returns from the copied-byte visitor.
The edge still matters for binary identity. The previous rebuild had
the right 320-byte extent with 36 fixed differences from +0x90 to
+0xb4 exclusive. The new one matches the five stores in order, at
output offsets 4, 1, 16, 0 and 8. The overlapping four-byte stores
agree at offset 4. See [offline.log](offline.log).

The complete FDE at 0x4e17580..0x4e176c0 has record 0x130095c,
CIE 0x103d604 and LSDA 0x37bc8c. The unplaced STT_FUNC matches
282/320 bytes raw, up from 246. All 280 bytes outside ten four-byte
ELF RELA fields agree, up from 244. Replaying those fields at the
previously observed bases reproduces 320/320 bytes. The CIE, CFI
with padding allowance and LSDA agree. The overflow Location at
0x649cef8 agrees in the 24-byte descriptor and full path after
remapping, including value.rs line 1096 column 17. The other seed
at 0x3b6fdf0 fails at exactly +0x90..+0xb4. It has its own existing
batch 9 comparison and receives no additional credit.

## Implementation and comparison

[seed.rs](seed.rs) retains the SeqAccess method for a SeqDeserializer
of copied slice bytes, rmp_serde errors and PhantomData of a boxed
Hip3Schema. It uses the locked MIT batch 10 probe's types and allocator.
[census.py](census.py) copies the local MIT OR Apache-2.0 serde_core
1.0.229 source with its license files into work/ for this experiment.
The only edit is the success branch immediately after the counter
increment in SeqAccess::next_element_seed. Evaluate deserialize once.
If the result is Ok, return Ok of its option. Otherwise map Some over
the error, which preserves the error. This is equivalent to the
original map(Some) for either variant. There is no change to the
iterator, overflow check, deserializer, result type or allocation.
This code generation choice is an inference. It does not identify
the production source or prove that production used a local patch.

The method pointer with three codegen units is material. The full
batch 10 binary with the same local branch gave 315 bytes and its
original visitor build had the 36-byte schedule difference. These
negative comparisons are retained separately from the registered
object. The latter's [320 bytes](bodies.bin) come from the additional
Rust link's saved object. [census.json](census.json) contains the
frame, original and source body hashes, placement bases, comparison
and controls. Reported symbol names omit path-dependent crate
disambiguators and anonymous constant hashes. No code bytes are
changed. Every omitted field and four fixed mutations fail. Ten
redirected fields survive masking and fail placement.

At +91 and +302 the compiled U8Deserializer and schema drop symbols
refer to 124- and 220-byte bodies. Their targets 0x549df20 and
0x4df44d0 measure 131 and 351 bytes. The earlier seed packet matches
these two independently. They still fail in this build. Three panic
and allocation-error helpers qualify locally. The allocator, memcpy,
resume implementation and transitive link layout remain open.
Next find a single compilation retaining both the matching seed
schedule and the two direct callee extents.

## Reproduce

From repository root on Linux x86-64, Python 3 with pyelftools 0.33
and Capstone 5.0.7. Rust 1.95.0 Cargo offline locked release with
five jobs, checked overflow and the [batch 10 harness](../RE-007-node115-dex-registry-identity-batch-10/harness/).
The extra rustc link uses opt-level 3, overflow checks, ThinLTO,
three codegen units, v0 symbols, saved objects and LLVM import limit
70. See build and compile_seed for complete flags. Use fresh paths.

~~~sh
p=research/work-items/RE-010-dex-hip3-boxed
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in a b; do
    python3 -B "$p/census.py" "work/boxed-$n" --build >"work/boxed-$n.log"
    cmp "$p/offline.log" "work/boxed-$n.log"
done
~~~

Omit --build to repeat the final link with the retained rlibs.
Use --write to regenerate the body and report. Two fresh builds
agreed. Neither the captured ELF nor any probe binary ran.

Replayed 2026-12-22 from builds under two paths of different length. Bodies and
logs are identical; `canonical()` also folds v0 back-references, whose spelling
moves with the crate hash.
