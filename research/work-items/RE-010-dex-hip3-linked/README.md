# RE-010 #3920 · One link for 0x4e17580 and both direct callees

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fefe0b89c7. Static ELF VAs, ends exclusive. No new byte credit.

## Observation

The [boxed probe](../RE-010-dex-hip3-boxed/) produced the complete seed
but its two direct calls selected functions of 124 and 220 bytes.
The [original visitor build](../RE-010-dex-hip3-seed/) had the right
callees and 36 fixed differences in the seed. In the new link all three
qualify together. The 320-byte object has the registered source hash,
including the error stores in order 4, 1, 16, 0, 8. The other fifteen
object bodies, including the four negatives, have the same hashes as
the visitor build. The compiled objects and the linked ELF come from
the same rustc command.

| Target FDE | Inferred role | Raw equal | Outside RELA |
|---|---|---:|---:|
| 0x4e17580..0x4e176c0 | Boxed schema seed | 282/320 | 280/280 |
| 0x549df20..0x549dfa3 | Schema from u8 | 113/131 | 111/111 |
| 0x4892290..0x489232a | MessagePack custom error | 138/154 | 138/138 |
| 0x4df44d0..0x4df462f | Schema drop | 308/351 | 303/303 |

[verify.py](verify.py) checks 12 complete FDEs including eight more
helpers, 1,902/2,195 raw and 1,883/1,883 outside 78 four-byte
relocations. The 12 pass CIE, CFI and applicable LSDA checks.
[records.json](records.json) has all 16 extents, hashes, comparisons
or extent failures and fields. The [log](offline.log) lists the eight
direct references. From the seed, the +91 and +302 fields select
the u8 and drop methods. The u8 method takes the address of Expected
display at +83 and calls the error constructor at +105. Drop selects
four cleanup helpers at +183, +228, +240 and +333. These are field
offsets. For each edge we resolve the object symbol, check its linked
STT_FUNC extent and decode the rel32 in the actual linked Rust ELF.
The destination must be that symbol's address. A one-bit redirection
still passes masking and fails this address test. Every qualified
body rejects a changed first byte and each single-field omission.
The verifier repeats the recorded #115 placements for the seed,
u8 method, error, drop and Expected method, including the overflow
Location, format, Expected table and method literal. The Rust link
also resolves the other 24 fields in those five bodies. Fourteen
GOT fields select the named symbols, three memcpy imports and three
resume stubs resolve through dynamic relocations, and the four data
references reproduce the path and coordinates, vtable with method,
format and schema literal. The other 46 fields on seven helpers are
object comparisons only in this packet.

## Build and interpretation

[seed.rs](seed.rs) retains a scalar BTreeMap iterator consumer and
an additional formatted error producer alongside the typed seed.
It uses the same local serde_core result branch as the boxed probe.
Taking the address of Error::custom directly in place of the formatted
producer also gave 320, 131 and 351 bytes but the error constructor
was 157 bytes against 154. This control can be repeated by replacing
`wrap as *const ()` with
`<Error as serde::de::Error>::custom::<std::fmt::Arguments<'_>> as *const ()`
in a scratch copy and running the same verifier, which rejects the
changed constructor. These consumers influence code generation.
They do not establish the original source. The first-field
[reachability result](../RE-010-dex-hip3-first/) is unchanged.

The four drop targets still fail here. 0x51db960 has 140/906 fixed
bytes equal. 0x524cbb0, 0x5859b30 and 0x4dfe280 measure 206/985,
278/632 and 109/108 bytes in object/target order. Only the separate
typed probes establish their matching bodies. Further work should
retain the matching iterator in this same link. Transitive formatter,
allocator, unwind runtime, other data and complete parent readers
remain open. No gate change or duplicate registration.

## Reproduce

From repository root on Linux x86-64 with Python 3, pyelftools 0.33
and Capstone 5.0.7. The boxed builder uses the locked offline batch 10
inputs. The second link uses rustc 1.95.0, opt-level 3, checked overflow,
ThinLTO, five codegen units, import limit 70, saved objects and v0
symbols. Crate disambiguators, anonymous constant hashes and LLVM
suffix numbers are canonicalized only in the serialized symbol names.
Use fresh directories. Omit --build for existing boxed build trees.

~~~sh
p=research/work-items/RE-010-dex-hip3-linked
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    python3 -B "$p/verify.py" "work/linked-$i" --build >"work/linked-$i.log"
    cmp "$p/offline.log" "work/linked-$i.log"
done
~~~

Three independently built boxed dependency trees reproduced the
same linked comparison. Neither node nor probe was executed.
