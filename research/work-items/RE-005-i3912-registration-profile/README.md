# RE-005 #3912 · Registration profile at 0x51a9130

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial reference bdff2bb196, Address replay on ba7c4626f7. How does the owned MessagePack writer pass its
six fields and which wrapper reaches the final serializer? Static only.
One action-wire and one foundation / vendored-crates window. No gate change.

## Evidence

ELF virtual addresses with exclusive ends. The [direct CValidatorAction
writer](../RE-010-i3912-direct-action-serializers/) at
0x5384ee0..0x538550b calls 0x51a9130 at 0x53851a2. The checker compares
the prior compiler excerpt, its CValidatorProfile call relocation and
the actual call bytes. The field base is saved in r14 at 0x51a9141.

| Wire key | Loads or address formation | Writer call |
|---|---|---|
| node_ip | 0x51a9173 takes +0x38 | 0x51a91d0 to 0x5a2fe40 |
| name | 0x51a91e3 reads +8 and +16 | 0x51a9230 to 0x57cf5d0 |
| description | 0x51a923f reads +0x20 and +0x28 | 0x51a929b to 0x57cf5d0 |
| delegations_disabled | 0x51a92aa reads byte +0x50 | 0x51a92de to 0x52f0010 |
| commission_bps | 0x51a92ed reads word +0x30 | 0x51a931b to 0x57cfd20 |
| signer | 0x51a932a adds 0x3c | 0x51a9337 to 0x520b770 |

The first three keys appear as immediate stores. The two longer keys
are at 0x91f912 and 0x91f926. Both string values load pointer and
length before testing named output. Both write_str returns are checked
against 2. At 0x520b778 the helper checks the flag at +0x1b. On the
named path it writes fixstr marker 0xa6 and the six bytes of signer.
Capacity exhaustion at the marker or fewer than six bytes remaining
for the key lead to the two reserve calls. Both modes pass Address
(0x935ee7, length 7) to the tail jump at 0x520b7cc.

## Implementation and comparison

[validator.rs](validator.rs) adapts the repository's MIT
[validator model](../../../src/node115-alt-trading-action-serialize/src/validator.rs)
to two String fields and a transparent CSigner. [profile.rs](profile.rs)
instantiates the profile directly, in its parent, and as a sequence element.
The dynamic name, tuple and vectors exercise generic code generation.
These are model choices. The two early loads and the Address literal
constrain code generation without proving the source types, validation
semantics or a complete action decoder.

[build.sh](build.sh) compiles against the locked control dependencies
and a disposable rmp-serde 1.3.0 copy with inline(never) on serialize_bool
and serialize_newtype_struct. It also outlines NodeIp and to_hex_raw.
No vendor changes persist. With stock rmp-serde the profile and field
measure 922 and 254 bytes. With six codegen units they measure 931 and
194, with extra pointer and capacity reloads on the fast path. Transparent
string wrappers give 880 and 197. That field still matches. These
controls isolate optimizer sensitivity, without inferring original flags.

| FDE | Raw equal | Fixed equal | Relocations | CFI rows |
|---|---:|---:|---:|---:|
| 0x51a9130..0x51a94dc | 888/940 | 872/872 | 17 | 16 |
| 0x520b770..0x520b835 | 184/197 | 181/181 | 4 | 8 |

Two distinct complete STT_FUNC sections, zero raw-identical, two
relocation-qualified, zero unmatched. Neither has an LSDA. The two
builds agree on the object hash, bodies and [records](census.json).
Before remapping the output directory, the selected code was identical
but LLVM anonymous symbol suffixes and object hashes differed. Masks
are four bytes with addend -4, three PC32 literals and eighteen PLT32
operands. All 21 destinations are measured and checked. Truncation,
extension and individual bit flips at all 1,137 offsets fail. The
[log](offline.log) includes the separate helper comparisons.

## Following the signer field

The first build agrees on the two registered callers but its local
hex writer specializes to a fixed size. Its Address helper measures
191 bytes. In a second build, [address.py](address.py) follows the
actual field relocation through two previously registered dependency
functions. Neither earns new credit. This is a check of the call from
this profile, not a reassignment of either helper.

The second build uses the vendored MIT/Apache-2.0
[impl-serde 0.4.0](../../../src/node115-risk-outcome-rmp/vendor/impl-serde-0.4.0/)
as a separate crate and keeps a heterogeneous numeric tuple and nested
vector serializer reachable. Both registered caller bodies remain
byte-for-byte identical to the first build's objects at function scope.
Without that tuple the profile measures 589 bytes. Compiling impl-serde
with overflow checks both off and on preserves all four comparisons.
These controls do not identify the original crate settings.

| Dependency FDE | Raw equal | Fixed equal | Relocations | CFI rows |
|---|---:|---:|---:|---:|
| 0x52f15d0..0x52f16ab | 204/219 | 203/203 | 4 | 10 |
| 0x2eabb50..0x2eabcde | 338/398 | 338/338 | 15 | 4 |

At +98 and +187 in 0x52f15d0 both GOTPCREL fields select slot
0x64e4d08. Its R_X86_64_RELATIVE addend is 0x2eabb50. Both calls pass
42 output bytes, 20 input bytes and a false skip flag. The name Address
has length seven so it skips the ten-byte extension name comparison.
The ordinary path passes the hex result to the same write_str as the
profile at 0x57cf5d0. The extension path references the 14 bytes
`expected tuple` at 0x918556. The checker resolves this literal across
object files. In to_hex_raw, both digit references select the lowercase
alphabet at 0x455d40. The capacity assertion at 0x6408a6 requires more
than 1 + 2 times the input length, so 42 passes for 20 bytes and 41 fails.

The [records](address.json) preserve the four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. [address.bin](address.bin) contains only
the two additional compiler excerpts. The [offline log](address.log)
records length and individual bit-flip controls on all four functions.
Six panic locations agree on line and column, with different path
prefixes and lengths (69 vs 65). The checker validates the respective
file suffixes. It resolves the six panic call slots, without claiming
their bodies or whole-program panic behavior.

## Boolean and shared growth calls

The growth build connects every immediate call from both registered
windows to a qualifying body in the same build. It compiles a scratch
copy of [rmp 0.8.14](../../../src/node115-db/vendor/rmp-0.8.14/) with
inline hints on write_marker, write_array_len and write_map_len.
The rmp-serde copy also outlines serialize_tuple. Leaving off the
two length hints gives a 103-byte serialize_bool while the profile
and signer still qualify. With all three hints, the boolean writer
retains a call to the general conversion routine. These code generation
choices give one reproducer without identifying the original flags.

At 0x52f0024 equal length and capacity take the slow path through
0x52f0073 to reserve. Both paths reach 0x52f0026, which zero-extends
the boolean and combines it with 0xc2. The call at 0x52f002c uses
the 78-byte Marker::to_u8 at 0x57d0b20. For the two discriminants
0xc2 and 0xc3 the unsigned comparison at 0x57d0b2b falls through
to the early return. The caller stores the byte at 0x52f0035 and
increments length. Only the conversion body selected by the boolean
relocation is measured, even when a second codegen unit emits a copy.
Its FDE inherits the CIE row without changes.


This build on b3cb0dcbab also adds a vector of 32-byte elements
to the Address build. Only the alignment varies between 16 and 32.
Both builds preserve the original bodies.bin and address.bin excerpts
and their checked destinations. With alignment 16 the reserve call at
0x5963a6f leads to a 206-byte finish_grow in the build. With alignment
32 the compiler retains comparisons against 17 at the instructions
corresponding to 0x596369c and 0x59636d8. The resulting 233-byte body
matches outside the four GOTPCREL fields. This constrains the optimizer's
view of alignments. It does not imply the profile contains over-aligned
elements or identify a particular extra vector in the node.

[growth.py](growth.py) starts at the profile and follows the actual
symbols referenced in the same build. The boolean, three NodeIp, eight write_str
and nine write_uint reserve sites use exactly the same symbol as the
nine direct reserve sites in the profile and signer field. This is 30
distinct call instructions across six bodies, counting the shared
write_str once. The following seven helper comparisons add no registry
credit. All have equal decoded frame rules and no LSDA.

| Helper | ELF VA range | Raw equal | Fixed equal | CFI rows |
|---|---|---:|---:|---:|
| serialize_bool | 0x52f0010..0x52f0080 | 106/112 | 104/104 | 12 |
| Marker::to_u8 | 0x57d0b20..0x57d0b6e | 78/78 | 78/78 | inherited |
| NodeIp | 0x5a2fe40..0x5a2ff3a | 234/250 | 234/234 | 8 |
| write_str | 0x57cf5d0..0x57cf85a | 623/650 | 614/614 | 12 |
| write_uint | 0x57cfd20..0x57d00a5 | 874/901 | 865/865 | 20 |
| reserve | 0x5963a10..0x5963a9e | 132/142 | 130/130 | 8 |
| finish_grow | 0x5963650..0x5963739 | 221/233 | 217/217 | 11 |

[growth.json](growth.json) records the edges, [growth.bin](growth.bin)
holds the seven compiler bodies in table order, and [growth.log](growth.log)
records the extent and bit controls. The 31 fields are four bytes each
with addend -4, 24 PLT32 and seven GOTPCREL. The string copy resolves
through the memcpy GLOB_DAT entry at 0x64df508. The two reserve failures
share 0x64df498, relocated to 0x141e264. The four allocation slots
resolve to 0x635a790, 0x635a7a0, 0x63577f0 and 0x6355830 in compiler
symbol order rallocx, realloc, mallocx and malloc. These are observed
bindings, with no claim of allocator leaf identity. See the separate
[reserve analysis](../RE-001-node115-reserve-growth/) for failure dispatch.
The NodeIp call at 0x5a2fe91 targets 0x50a2c50. Its Ipv4Addr candidate
is 1,213 bytes against 995. The next build addresses this mismatch.

## NodeIp text and tuple paths

On 6d14818757 the same profile and signer bodies also reproduce with
the seven dependencies below. This extends the 0x5a2fe91 call from
NodeIp. All addresses are #115 ELF VAs with exclusive ends. Calls
outside the lane are checked only as dependencies. No additional
windows are requested.

At 0x50a2c6e a nonzero serializer byte at +0x1a selects dotted text.
Two overlapping stores initialize 15 dots on the stack. The first
octet is handled inline, with comparisons against 99 and 9. Calls
at 0x50a2f67, 0x50a2f86 and 0x50a2fa3 format the remaining octets.
All four digit table references across the two bodies resolve to
the 200 bytes at 0x91b2fc containing decimal pairs 00 through 99.
0x50a2fb7 calls the profile's write_str.

The zero branch loads four octets. At 0x50a2cdd the serializer byte
at +0x1c is compared to 2. Other values lead to individual write_uint
calls. Equality buffers bytes for tuple termination at 0x50a2f38.
The check at 0x5325179 takes the binary length path for lengths at
least 16. For shorter lengths the loop at 0x5325180 tests the sign
bit of each byte. Four octets all at most 127 take the array writer
at 0x53251af. A single 128 takes the binary writer at 0x532519c.
These are static branch consequences. This does not establish which
configuration was used for a particular registration.

The 16-unit build uses [ip_model.py](ip_model.py) on disposable copies.
It adapts the [serde_core 1.0.229 serializer](../../../src/node-runtime/vendor/serde_core-1.0.229/src/ser/impls.rs)
under its MIT / Apache-2.0 terms to a transparent Ipv4Addr wrapper.
Two copies of the same decimal routine allow inlining on the fixed
buffer and outlining on the variable slices. The probe retains
function pointers to the variable formatter and both length writers.
It keeps the write_marker and write_map_len hints and removes the
array hint and tuple outline. The unchanged MIT rmp write_bin_len
function is compiled in the module of write_array_len. These are
compiler placement hypotheses. In the separate-module control the
IPv4, formatter and tuple excerpts still agree, but the actual callees
of tuple end are 548 and 488 bytes against 349 and 291.

| Reached body | ELF VA range | Raw equal | Fixed equal | CFI rows |
|---|---|---:|---:|---:|
| IPv4 | 0x50a2c50..0x50a3033 | 932/995 | 919/919 | 16 |
| Decimal octet | 0x50a3340..0x50a3462 | 234/290 | 234/234 | 8 |
| Tuple end | 0x5325140..0x5325284 | 295/324 | 292/292 | 16 |
| Binary length | 0x57cf350..0x57cf4ad | 335/349 | 329/329 | 12 |
| Array length | 0x57cee80..0x57cefa3 | 280/291 | 275/275 | 12 |
| Byte vector growth | 0x141e080..0x141e0db | 86/91 | 83/83 | 6 |
| Byte vector finish | 0x141e0e0..0x141e162 | 122/130 | 122/122 | 5 |

[ipv4.py](ipv4.py) follows the actual symbol references in two builds
and requires the three earlier excerpt files to reproduce. The
[compiler excerpts](ipv4.bin) above add 2,284 raw equal bytes of
2,470 and 2,254 equal fixed bytes. The [records](ipv4.json) bind
25 PLT32, 19 GOTPCREL and 10 PC32 fields of four bytes with addend
-4. The two length writers share a different LLVM copy of Marker
from serialize_bool. Both copies reproduce all 78 bytes with zero
relocations. Only one target is counted. The [log](ipv4.log) records
single-byte XOR and length controls, frame comparisons and the two
raw-equal LSDAs at 0x389f50 and 0x3a3554. The alloc object has two
130-byte FDEs. The PC32 relocation at .eh_frame+0x9c selects the one
with the same frame rules. The other differs.

Four calls through the slot at 0x64df688 resolve to 0x141e080. Failure
dispatch uses 0x64df498 as in reserve. The cleanup paths share
0x64df4a0 resolving to 0x635de30 and the _Unwind_Resume PLT entry at
0x63f0a50. Allocator, panic and unwinder code beyond the measured
bodies remains open. The six bounds check locations in the target
refer to serde_core/src/ser/impls.rs lines 773–775, 779–780 and 783.
The probe uses profile/main.rs with a line offset of -693. The
columns agree at 9. Location data therefore still differs.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3,
pyelftools 0.33 and binutils 2.42. Use fresh directories or reuse the
liquidate control dependencies. No captured or generated ELF is run.

```sh
p=research/work-items/RE-005-i3912-registration-profile
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-005-i3912-liquidate-rmp/liquidate.py work/fresh23-control --build --control
for i in a b; do bash "$p/build.sh" work/fresh23-control work/zc23-$i full; done
for i in wrapped six stock narrow; do bash "$p/build.sh" work/fresh23-control work/zc23-$i "$i"; done
python3 -B "$p/census.py" work/zc23-{a,b,wrapped,six,stock,narrow} >work/replay23b.log
diff -u "$p/offline.log" work/replay23b.log
for i in first second; do bash "$p/build.sh" work/fresh23-control work/v24-$i address; done
for i in checked small; do bash "$p/build.sh" work/fresh23-control work/v24-$i "$i"; done
python3 -B "$p/address.py" work/v24-{first,second,checked,small} >work/address-replay.log
diff -u "$p/address.log" work/address-replay.log
for i in a b; do bash "$p/build.sh" work/fresh23-control work/z25-$i align32; done
bash "$p/build.sh" work/fresh23-control work/z25-c align16
bash "$p/build.sh" work/fresh23-control work/z25-d marker
python3 -B "$p/growth.py" work/z25-{a,b,c,d} >work/growth-replay.log
diff -u "$p/growth.log" work/growth-replay.log
for i in a b; do bash "$p/build.sh" work/fresh23-control work/run26-$i ipv4; done
bash "$p/build.sh" work/fresh23-control work/run26-c apart
python3 -B "$p/ipv4.py" work/run26-{a,b,c} >work/ipreplay26.log
diff -u "$p/ipv4.log" work/ipreplay26.log
objdump -d -Mintel --start-address=0x50a2c50 --stop-address=0x50a3033 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5325140 --stop-address=0x5325284 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x52f0010 --stop-address=0x52f0080 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57d0b20 --stop-address=0x57d0b6e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5963650 --stop-address=0x5963739 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x52f15d0 --stop-address=0x52f16ab artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x51a9130 --stop-address=0x51a94dc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x520b770 --stop-address=0x520b835 artifacts/node/115/hl-node
```

Use `--write` to reproduce bodies.bin and census.json. Use `--register`
to route the existing registrar's output to the two owning shards
and then run make catalogue.

## Results and limitations

NodeIp, write_str, write_uint and reserve qualify in this build outside
their own fields. With only byte and word vectors the reserve helper
shrinks to 127 bytes while both callers still qualify. Adding zero-sized
and 1,025-byte elements keeps the size-zero check and the large-element
growth case in the same 142-byte function at 0x5963a10. All nine reserve
calls across the two writers resolve there. No extra helper credit.

The first build uses separate [RE-002 reserve](../RE-002-node115-sort-reverse-link/)
and [RE-010 serializer](../RE-010-alt-action-serializers/) comparisons
for the narrow control, boolean and Address destinations. In the second
build only serialize_bool still needs a separate witness (68 vs 112).
Its write_marker stays out of line. The final build closes that gap.
Parent identity, transitive callees, location path equality, final
placement and complete unwind sections remain open. Next trace the configuration bytes
from the enclosing owned serializer to the tests at 0x50a2c6e and 0x50a2cdd.
