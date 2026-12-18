# RE-011 #3922 · eth_usingBigBlocks named argument

Component evm-rpc, Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial model at 81fb3c0d69, location checks at 6df1874449. Independent Rust derived reader using the MIT
RE-002-node115-deps-wave-alloy-serde harness and its locked dependencies.
This tests the unresolved 1800 vs 1712 byte comparison in
RE-011-i3922-named-readers. No gate change.

## Observations

Link-time ELF VAs, ends exclusive. The method association comes from
RE-011-i3922-jsonrpsee-server-glue. In the poll at 0x2cff780, the call at
0x2cff801 targets 0x1d73eb0. That wrapper calls the reader at 0x1d73ef9.
The reader's FDE at 0x10c59dc spans 0x1f2ab10..0x1f2b1c0. Its calls at
0x1f2ac96 and 0x1f2ae55 both target 0x298d2f0. The rebuild calls Alloy's
FixedBytes<20> decoder at both offsets. The reader references the seven
bytes of `address` at 0x5d287f in the missing and duplicate field paths,
with separate format strings at 0x4325c4 and 0x43351a.

A derived ParamsObject containing one required Alloy Address reproduces
this map and sequence logic. The inferred map ignores unrelated keys and
rejects a duplicate before decoding its second value. The sequence code
in this reader does not establish how positional requests are routed.
The synthetic guards exercise those cases and malformed addresses. They
run only on the independently compiled Rust.

## Comparison

One complete FDE, now registered independently by the server-macro packet. 1540/1712 bytes equal before placement. All 1532
outside the 45 four-byte object relocation fields agree. No mask beyond
R_X86_64_PC32, PLT32 and GOTPCREL displacements. records.json includes
the compiler bytes, difference offsets, relocation roles, destinations,
constant and vtable checks, and unwind data. bodies.bin concatenates
the reader and supporting naming code. No credit for support functions,
wrapper, poll or other probes. The reader's CIE, CFA program, personality,
range, LSDA at 0x1dcd68 including 13 call-site rows, and type references
agree using tools/unwind_compare_115.py. Build-specific crate hashes
are suppressed in the demangled symbol only.

## Linked destinations

targets.py resolves the 35 function references, including vtable entries,
against #115 and cross-checks the 22 distinct destinations. At 20 of these
addresses it replays the separate registered comparisons, checks exact FDE
ends and rejects a first-byte mutation. targets.log gives VA, size, raw
equal bytes, masked bytes, FDE agreement, registry ID and inferred role.
18 are raw equal with their registered sources. The Display formatter at
0x24a7c50 and invalid_length at 0x2cf1300 still use one and two relocation
fields respectively. This accounts for 5018/5028 raw bytes in previously
counted windows. These source images include linked candidates. This
check does not independently reproduce their placements or nested callees.
The PLT entry at 0x63f0a50 jumps through 0x64ee178, whose JUMP_SLOT
names the undefined _Unwind_Resume. The last destination, 0x298d2f0,
is the unmatched field decoder.

## Panic locations

The first Alloy build with serde_json 1.0.157 matched the instruction
comparison but disagreed on five panic references. Its read.rs 597 mapped
to 570, de.rs 1967 to 1849 twice, and de.rs 1956 to 1838 twice. The
vendored 1.0.152 build keeps the same reader code and resolves all five
without line adjustments. The decoded target records at 0x64229e8,
0x6424458 and 0x6424440 have read.rs 570 column 9, de.rs 1849 column 17
and de.rs 1838 column 17 respectively. The check follows each PC-relative
operand, the relocated path pointer and the path length, comparing the
file suffix, line and column. Full path prefixes and exact dependency
provenance remain unknown.

As a cross-check, related.sh rebuilds the three RE-011-i3922-named-readers
and six RE-002-node115-elf-json-struct-readers RPC windows with 1.0.152
in place of 1.0.154. The older comparison accepted read.rs 597 as 570.
Now all nine registered source hashes and 45 location references agree
without adjustment. related.log gives link-time starts, lengths, body
hashes and relative displacement offsets with their destinations. These
are the same three records as above across 50 references in ten FDEs.
No additional credit for repeated uses or previously registered readers.

Both checks reject a one-line change at each location. The address checker
also rejects truncation, an opcode flip, omission of the first relocation,
a short FDE, substitution of the number decoder at 0x26e9e00, and separately
redirected address, missing and duplicate literals.

## Reproduce

From repository root, Linux x86-64 with rustc 1.95.0, GNU c++filt 2.42,
Python 3.12, Capstone 5 and pyelftools. Use fresh work directories.
The build uses vendored Alloy primitives 1.7.3, EIPs 2.1.1 and serde
1.0.229. The scratch manifests point at the repository's vendored
serde_json 1.0.152 and change only its version in each copied Cargo.lock.
Release optimization 3, overflow checks, ThinLTO, 16 CGUs, v0
symbols and save-temps. No release link or captured code execution.

```sh
p=research/work-items/RE-011-i3922-using-big-blocks
for d in work/aa work/ab; do bash "$p/build.sh" "$d"; done
python3 -B "$p/verify.py" work/aa work/ab
python3 -B "$p/verify.py"
python3 -B "$p/targets.py" | diff - "$p/targets.log"
bash "$p/test.sh" work/aa
for d in work/r152a work/r152b; do bash "$p/related.sh" "$d"; done
python3 -B "$p/related.py" work/r152a work/r152b | diff - "$p/related.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The test build uses the system allocator in the scratch test crate. To
regenerate records pass --write with both release directories. offline.log retains the
replay and guard results.

## Gaps

The shared child at 0x298d2f0 compiles to 1578 vs 1719 bytes. Neither its
body nor exact field type provenance is established. The other seven parent
probes in readers.rs include a previously matched number reader and six size
misses, listed with hashes in the log. No linked placement, complete helper
or data closure, or whole-component identity. The server-macro packet on main at 84b4ed20aa now covers all six
size misses through a different build. This packet adds no registry entries.
Next isolate the error cleanup in the shared child at 0x298d2f0.

## Checking the wrapper calls

At base adcd70e0c5 I also rebuilt 16 serde_json from_trait wrappers in the
same Alloy harness. This includes the address reader's wrapper at 0x1d73eb0.
These are existing dependency windows, including six 270-byte template
comparisons in deps-wave-3929. No additional coverage or registry edits
for the wrappers. The question is whether the compiler instantiations for
these argument layouts lead to the right named visitors in the linked image.

Run the following from the repository root after the baseline builds above.

```sh
for d in work/wa4 work/wb4; do bash "$p/build.sh" "$d" wrappers; done
python3 -B "$p/wrappers.py" work/wa4 work/wb4 work/aa | diff - "$p/wrappers.log"
```

The extra schemas in additional.rs use the hash, number and receipt
fields of the two earlier reader packets. The storage schema uses the
fixed-byte then integer alternatives established at 0x2666d20 in
RE-011-storage-read-115. slot.rs derives an untagged decoder independently.
In contrast, the baseline U256 field yields tag 3 where the wrapper at
0x1d75220 compares tag 2 at 0x1d7526e and stores it at 0x1d75302. The
immediates at offsets 80 and 228 are the only changes to that wrapper.
The two-alternative layout resolves both. It does not resolve the storage
visitor at 0x1f4f020, which still builds to 3332 versus 3326 bytes.

wrappers.log records the poll call site, wrapper start, inner call site and
visitor start as ELF VAs, followed by the FDE length, raw equal count, FDE
and LSDA addresses, site count, source and target SHA-256, substituted
visitor VA, count of other wrappers with identical compiler bytes, and
relocation offsets relative to the wrapper. The 16 separate FDEs have five
distinct compiler bodies. Of 4406 bytes, 4134 match raw and all 4086 outside
the 80 four-byte relocation fields match. All 48 call-site rows and the
six unwind comparison fields agree. The call displacements in order are
PLT32 to the schema's visitor, GOTPCREL through 0x64df4a0 to 0x635de30,
PLT32 to 0x1d75420, the same allocator slot, and PLT32 to 0x63f0a50.
The last transfer is the import checked by targets.py.

For each wrapper the verifier changes the visitor call to that of a
different wrapper with identical object bytes where possible, falling back
to another of the same size for a singleton. The masked comparison still
passes but the resolved destinations differ. It also rejects a truncated
body, a flipped opcode and a short frame. This distinguishes call paths,
without establishing global uniqueness of callers or the original Rust
types. These checks cover the wrappers only. They do not establish
equivalence of every visitor, its callees or the enclosing async polls.

## Storage-key dispatch and error formatting

At 63143ce47b I extended the wrapper comparison through the two
eth_getStorageAt visitor calls at 0x1f4f20d and 0x1f4f6d3 to 0x2666d20.
The following check uses the two wrapper builds and the same target as above.

```sh
python3 -B "$p/storage.py" work/wa4 work/wb4 | diff - "$p/storage.log"
```

The parent FDE spans 0x2666d20..0x2666ec2. Its calls at 0x2666d2d,
0x2666d7b and 0x2666df9 reach the Content reader 0x1d6ca70, fixed reader
0x21cf920 and number reader 0x21cfe10. The latter two consume the same
buffer at rsp+0x28. The fixed success path at 0x2666db0 jumps past the
second attempt. See RE-011-storage-read-115 for the initial branch analysis.

The new comparison follows five callees of the Content reader and checks
the three Expected formatter pointers in the two alternative readers.
All eleven dependency functions already have registrations. The two new
builds agree on the 5773 bytes, 127 PC32/PLT32/GOTPCREL relocations, data
models and unwind records. Against the ELF, 5307 bytes match raw and all
5265 outside the relocation fields match. The FDE extents, CIEs, CFA
programs, personality, LSDA and type references agree, including 34 site
rows. storage.log records each start VA, length, raw count, source and target
hashes, frame and LSDA addresses (zero for absent), relative site rows,
mask offsets, resolved edges, data and location checks. The checks use
the same file suffix convention as above, including serde/src/private/de.rs
2490 column 21. No line translation is applied.

The compiler dispatch offsets agree for all 33 entries at 0x5cecc0 and
all 22 entries each at 0x5e45b4 and 0x5e4664. For Content tag 4 the latter
two tables dispatch to +520 and +94 respectively. For tag 20 they dispatch
to +67 and +469. These are offsets into the fixed and numeric functions,
respectively. The builds also recover the null drop, size, alignment and
formatter at 0x6433e70 (0, 1, 0x26a15f0), 0x642c100 (8, 8, 0x5c4ef80)
and 0x6440f28 (0, 1, 0x29b04d0). The numeric visitor refers to its table
twice. Moving each table or vtable reference by four bytes preserves the
masked comparison and fails the data check. Each body also rejects a flipped
opcode, truncation and a shorter FDE. Each panic location rejects a changed line.

The parent itself remains unmatched. In the wrapper build, the 290-byte
derived untagged reader calls Error drop twice. The 418-byte target tests
the error discriminant at 0x2666d8e and 0x2666e0c and calls 0x26ae520 in
the tag-one paths. To inspect the difference, use the following commands.

```sh
objdump -d -Mintel --start-address=0x2666d20 --stop-address=0x2666ec2 artifacts/node/115/hl-node
nm -S work/wa4/objects/*.o 2>/dev/null | c++filt -i -s rust | grep JsonStorageKey
```

These results support the fixed-then-numeric interpretation at the child
boundaries. They do not prove the exact source crate of the parent.
Notably, the local alloy-serde 2.6.1 storage.rs uses a custom visitor.
An equal parent caller in the server-macro packet does not establish
that decoder. Nested callee destinations in storage.log are observations,
and only the eleven selected bodies have been checked here. Linked placement,
all remaining call targets, all error paths and component identity remain open.

The test command above also compares the two decoders on a 32-element
array of 255. The independent untagged model accepts it as 32 fixed bytes.
The locked alloy-serde 2.6.1 JsonStorageKey rejects it. This distinguishes
the two candidates against the array path documented at 0x21cf920 in
RE-011-i3922-evm-rpc-rebuild-slot-values. The guards also check 31 and
33 elements, byte 256, unsigned 0, 1 and u64::MAX, negative zero, -1,
a decimal, an exponent, u64::MAX + 1 and null. These tests execute only
the Rust models. storage.log includes the mismatched parent hashes, the
two object drop displacement offsets and target tag-one call VAs.

## Rebuilding the JsonStorageKey decoder at 0x2666d20

Follow-up at e5638569d2, same target and tools. The parent mismatch
above is the baseline for this experiment. The two direct calls in the
eth_getStorageAt visitor bind the new comparison to the RPC path.
The target FDE at 0x1126250 spans 0x2666d20..0x2666ec2 and the LSDA
at 0x22a320 has nine site rows. The 62 bytes starting at 0x5f3d0b name
the untagged enum. They are checked against the object constant.
All addresses here are original ELF VAs.

The new independent Rust implementation in key.rs uses the private
Content interface from the locked serde 1.0.229. It buffers once, tries
B256 first and U256 second, discards each individual error and constructs
a custom error only on failure of both. Mapping the decoded value into
the enum before converting the result into an option preserves the
target success copies and tag tests. The successful build also retains
an unrelated Result with std::io::Error in the harness, outside the
compared function. This keeps the io error destructor available out of
line in this compilation. No compiler IR or machine code was edited.

The two clean builds agree on all 418 bytes of this function, all
16 object relocations and unwind data. 359 bytes agree with the target
before placement and all 354 outside those fields agree. This is one
relocation-qualified FDE, zero raw-equal FDEs and zero unmatched in the
one-function comparison. key.bin contains only unplaced compiler bytes.
key.json has the raw mismatch offsets, compiler relocation types and
addends, linked destinations, FDE references and LSDA rows. The parent
uses only four-byte PC32, PLT32 and GOTPCREL displacements with addend -4.
The verifier rejects an opcode change, a shorter frame, omission of a
relocation and each of 16 redirected references, including substituting
the integer decoder for the fixed decoder while preserving masked bytes.

The check follows the exact local section or external v0 symbol from each
of the six direct Rust callees. All six compiler bodies agree outside their
own relocation fields and have matching unwind records. Only the parent
is new. In addition to the three readers above, the two calls to 0x26ae520
bind to std::io::Error drop (206 bytes), 0x2e322d0 to the custom string
error (123 bytes), and 0x26b1b00 to Content drop (445 bytes). In key.log,
the first two rows record both raw Content drop comparisons. The object
may resolve its self-calls locally or emit PLT32 fields at +189 and +203.
The check requires each to return to the same function start in either
case. The local form has 393 raw-equal bytes and the relocated form has
385. Neither copy earns additional credit. The other five child records
in key.json are stable between builds. Their nested relocations are
comparison masks only. In particular two PC32 references in 0x21cfe10
have addend -2.

Five references to 0x64df4a0 resolve to 0x635de30 and the cleanup panic
slot 0x64df4c0 resolves to 0x1680cab. The resume call uses the PLT entry
checked above. The allocation shim supports the call ABI comparison only.
Attribution to an Alloy-style dependency is inferred from the name,
representation and role. The precise crate revision remains unknown.
This is dependency evidence allocated to evm-rpc. No first-party credit
or identity gate is requested. Linked placement, transitive callees,
the surrounding polls and complete RPC extents remain open.

Reproduce from the repository root with two fresh output directories.

```sh
p=research/work-items/RE-011-i3922-using-big-blocks
for d in work/key6a work/key6b; do bash "$p/build.sh" "$d" key; done
python3 -B "$p/key.py" work/key6a work/key6b
bash "$p/test.sh" work/aa key
```

The last command reuses the scratch manifest created by the baseline
build. It exercises the same array, number and malformed-input guards on
key.rs, checks the exact error prefix, and verifies that a zero-padded
32-byte hex string chooses Fixed while "0x1" chooses Quantity. Only
the authored test build runs. To regenerate key.json and key.bin use
--write with both build paths. The optional --register flag uses the
repository upsert helper and refuses conflicting windows. The first two
log rows can vary as described above. The remaining rows give VA, size,
raw equality, relocation count, LSDA row count, source digest and symbol.
Next check the shared FixedBytes<20> decoder at 0x298d2f0 with its own
error cleanup and caller context.

## Address decoder at 0x298d2f0 remains unmatched

Follow-up from c2836ef300, same #115 digest and pinned harness. This
experiment keeps an addressable std::io::Error destructor in the RPC
module and sets five codegen units for deps_alloy_serde. The function
pointer is passed to black_box and never invoked. The other packages
retain the baseline settings. These are comparison parameters only.
Use fresh directories from the repository root.

```sh
p=research/work-items/RE-011-i3922-using-big-blocks/address
for d in work/adr6a work/adr6b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/compare.py" "$d" | diff - "$p/offline.log"
done
```

Both builds recover the 1719-byte extent versus 1578 previously. The
FDE at 0x11600b4 covers 0x298d2f0..0x298d9a7, reached by 0x1f2ac96 and
0x1f2ae55. CIE, CFA, personality, types and all 13 LSDA rows at 0x247c4c
agree. Both bodies decode to 404 instructions. 1567 bytes agree raw.
1559 of 1563 bytes outside 39 four-byte object relocation fields agree.
One unmatched body, no registration. The script checks all switch entries
at 0x600520, both references to the Expected vtable at 0x6433f90 with
formatter 0x26a1c40 and five panic coordinates. The log lists field
VAs, relocation types, referenced VAs, resolved VAs and inferred roles.

Four unmasked bytes differ in the order of two overlapping stores
at 0x298d532 and 0x298d536. After two four-byte loads from rsp+0x20
and rsp+0x23 the target stores ECX at rsp+0x3b then EAX at rsp+0x38.
The compiler reverses those stores. Both write the byte from rsp+0x23
at rsp+0x3b. The resulting seven bytes therefore agree for all inputs
assuming ordinary private stack memory and no intervening observation.
The checker rejects changing the overlap by one byte in either sequence.
This local observation does not justify masking either instruction.

Three previously registered helper destinations have relocation-qualified
candidates and matching frames in both builds, 570 raw-equal of 672
bytes across them. The candidate at 0x29e3b10 is a Result drop with a
FixedBytes<256> compiler symbol even though this caller parses 20 bytes.
The 116-byte drop match alone cannot identify the payload. The other
two candidates are std::io::Error drop at 0x29eca70 and custom FromHexError
at 0x2e32040. These are comparisons of candidate bodies, without claiming
unique symbols, complete nested linkage or additional coverage. Next
isolate the ordering of the seven-byte stack copy before the return.
