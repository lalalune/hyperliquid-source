# RE-002 #3929 • Tracing metadata and callsite cycles

RR04, ELF integration, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `03277004f0a6849323ff9bb44abe6c78e3a66f72`.
Static dependency comparison only. No registry, gate or executable credit.

## Result

[RR04](../RE-002-i3929-rr04-data-and-executable-integration/README.md)
reported 571 pointers from RELRO into mutable data and 552 self-pointers
to string tables. **All 552 are the field lists of the same 571 tracing
callsites.** The other 19 field lists have length zero, pointer word 8 and
no relocation. The verifier independently recomputes the RR04 predicate
with decoded FDE starts, then requires exact slot-set equality. The
[earlier h2 build](../RE-002-i3929-h2-tracing-log-census/README.md) identified
one of the metadata loads. This extends that observation to the full data
family and compares the compiled static objects.

| Source hypothesis | Metadata + mutable callsite pairs equal / observed |
| --- | ---: |
| alloy-trie 0.9.5 | 23 / 23 |
| h2 0.3.26 | 266 / 266 |
| hyper 0.14.29 | 118 / 118 |
| hyper 0.14.16 against z_forks/hyper-fork | 141 / 160 |
| jsonrpsee-core 0.26.1 | 3 / 3 |
| base/src/lu.rs (private, no build) | 0 / 1 |

These 551 pairs have **79,344 raw-equal bytes** before relocation. This
includes zero relocation storage. Each match also requires the raw field
array and vtable bytes, exact relocation offsets, metadata back-edge and
all resolved strings, including field order. The eight h2 groups with
indistinguishable payloads have enough separate source statics for all
copies. There are 533 distinct matching payloads. The log retains all
candidate META symbol hash suffixes for ambiguous groups. No claim of
which copy corresponds to which expansion. Extra source statics can be
dead in the node.

| Distinct target storage | All | Reached from matching pairs |
| --- | ---: | ---: |
| Field arrays / vtables | 92 / 38 | 90 / 36 |
| File bytes including pairs, arrays and vtables | 86,880 | 83,872 |
| R_X86_64_RELATIVE slots | 4,840 | 4,672 |
| File bytes outside those slots | 48,160 | 46,496 |
| Additional .rodata string bytes, union | 41,212 | 39,999 |

Each column is a separate union. Shared arrays, overlapping strings and
vtable copies are counted by physical address. These are observed extents,
not a link replay. One source vtable can explain multiple node copies.
The table excludes the TypeId pool word and method code.

## Evidence

[offline.log](offline.log) retains every metadata, callsite, vtable and
field array VA, source comparison, file and line, all method addresses,
raw method bytes and object hashes. Addresses are ELF VAs. Subtract
0x2000 for RELRO, 0x3000 for .data and 0x1000 for .text file offsets.
.rodata is identity mapped. The seed catalogue has no inferred seeds.

For each .data.rel.ro slot S targeting .data, the 120-byte record starts
at M = S − 64. Observed offsets are level +0, optional line +8, name +16,
target +32, field slice +48, callsite and vtable +64/+72, module +80,
file +96 and event/span kind +112. Each string is a pointer and byte
length. The 24-byte mutable object points back to M at +0 and starts
with interest 0xff at +16. In h2 decode_frame (FDE start 0x17855e0),
0x1785625 loads 0x64f0bf8 → 0x64133d8. The byte load at 0x17856dd reads
0x64f0c88 + 16 and 0x17856f9 reads the associated 0x6413910 pointer.

Source edges are R_X86_64_64 with symbol offsets and addends. Target
edges are RELATIVE with load-base-relative addends. The comparator
never inserts target addresses. For example 0x63f6150 + 64 points to
0x64efa30 and +72 to 0x63f6120. All 38 vtables have null drop, size
24, alignment 8. Their three method slots agree with tracing-core
0.1.34 DefaultCallsite in the five compiled objects. At +24 all use
0x5d002e0, a raw-equal 24-byte set_interest ending in xchg at object
offset 16. At +32 the four-byte metadata getters match raw. At +40
private_type_id matches only outside the compiled PC32 field [6,10).
The verifier requires complete FDE lengths and decodes each displacement
individually. All 38 reach 0x453670, whose 16 bytes **differ** from
the compiled pool word. A getter's instruction shape alone cannot identify
the Rust type. The vtable context supplies the attribution.

## Reproduce

From repository root on Linux x86-64, Python 3.12.3, pyelftools 0.33,
GNU ar 2.42, rustc 1.95.0 (59807616e). Use the four existing locked
census harnesses named in build.sh. They pin tracing 0.1.41 with log
and tracing-core 0.1.34. The script builds only public library targets
with release optimization, overflow checks, LTO off and one final crate
codegen unit to retain unlinked sections. File prefix remapping models
the observed build paths. These choices do not establish production flags.
No source patches or captured execution.

```sh
p=research/work-items/RE-002-i3929-elf-tracing-metadata
bash "$p/build.sh" fetch  # omit with cached locked dependencies
for d in A B; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "work/$d" > "work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two fresh target directories produced the same five object hashes and
report. Controls cover 0–7 fields and reject a changed line, back-edge,
interest, vtable size and field-name destination. The 19 unmatched fork
events span client/connect/http.rs (8), client/client.rs (10) and
upgrade.rs (1). The private tokio_spawn_forever span is at 0x6401378.
Remaining work includes the differing TypeId, exact fork edits, global
placement, other callers, unwinding equivalence and runtime registration.
Next compare the fork events to upstream caller sites independently of
their line numbers.
