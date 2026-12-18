# RE-006 #3915 • Which order and level writers do these ten serializers call?

Orderbook, Linux x86-64 node #115, ELF VA coordinates.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static partial result on base dce6a79d39. The Rust, lockfile, source bytes and
earlier unplaced comparison are in [orderbook-serde-types](../RE-006-node115-orderbook-serde-types/).
The ELF reader and CFI comparison come from [twap-link](../RE-006-i3915-twap-link/verify.py).
All are MIT repository code. No target execution.

## Observations

Each row covers two complete FDEs. The starts, nested targets and children
in each row are in corresponding order. The children are observed direct calls
in the nested targets. The shared 0x5194630 has one child entry in this table.

| Writer | Starts | Each | Nested target | Distinguishing child |
|---|---|---:|---|---|
| Entry pretty JSON | 0x591d9c0, 0x591e1a0 | 887 | 0x5194cf0, 0x5195070 | 0x520a160, 0x5209c50 |
| Entry owned MessagePack | 0x591dd40, 0x591df70 | 552 | 0x5194630 twice | 0x5192420 |
| Levels pretty JSON | 0x5915720, 0x5915930 | 518 | 0x507e130, 0x5070a40 | 0x5064030, 0x5013e50 |
| Levels owned MessagePack | 0x5915100, 0x59154f0 | 557 | 0x52c2c10, 0x52ba090 | 0x531bb10, 0x53173f0 |
| Levels named MessagePack | 0x5915330, 0x5915b40 | 443 | 0x52b9960, 0x5274c90 | 0x53173f0, 0x531bb10 |

The two MessagePack Levels pairs use the same two tuple writers in
opposite address order. All four collectors and both JSON grandchildren
call 0x5138500 (B-tree iterator advance). The JSON Entry tail jump goes
to the separate vacant variant writer at 0x58621d0. Its LEA addresses
`v` immediately before the occupied writer's `o` at 0x937c84.

[offline.log](offline.log) gives half-open extents, one validated incoming
call per writer, full text hashes, candidate trials, and every RELA as
hex offset / decimal type / role / destination VA. Mismatch indices are
decimal. Type 4 covers direct calls and the tail jump, 2 RIP-relative
addresses, 9 GOT references including memcpy loads. All use signed
32-bit S+A-P with A=-4. No post-placement masks. The three GOT slots
have zero file contents. The dynamic entries name memcpy (GLOB_DAT)
and the add/sub overflow functions (RELATIVE). For both serde_json
Locations the object R_X86_64_64 path relocation and target RELATIVE
are checked separately. Paths differ in prefix and vendor directory.
The suffix, source lines 2022 and 2032 and column 9 agree with
`PrettyFormatter` changing the indent. The path bytes are outside the
text and frame comparison.

## Scope and inference

The pinned harness has opaque order, price and level payloads. The method
tests **conditional placements**. From the original target observations
we derived length and call-site filters for other FDEs. The replay
enumerates those candidates without reading a subject displacement
as a link value. It tries both assignments for each ambiguous writer
against #115, retaining all eight wrong trials. Exactly one fits each.
This is target-assisted selection. The OrderA/B names do not identify
markets. Neither the collector type nor payload semantics follow from
body length. Shared helper bindings use other linked dependency windows
and the earlier vacant writer record. No helper, vtable, data window,
or global linker identity credit is added.

Two Rust builds give seven selected STT_FUNC sections with five distinct
byte strings. They reproduce **5,605/5,914** bytes before applying 94
object RELAs and **5,914/5,914** after. The same ten registry IDs retain
their original candidates. No additional function count. The complete
704 bytes of FDEs match after CIE-distance and initial-PC placement,
including the ten ranges and CFI. A shared 24-byte zR CIE matches once.
These entries have no LSDA. The 178 corruption checks cover each field,
dropped and malformed relocations, body truncation and mutation, CIE
pointer, PC, extent, CFI and swapped panic location. No gate change.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools
0.33, Capstone 5.0.7. The script builds twice in fresh work directories
with cargo +1.95.0 build -j4 --release --locked --offline, save-temps,
ThinLTO, 32 CGUs, opt-level 3 and overflow checks. Only the build runs.
The registration pass adds `--register` to the same Python command and
uses byte_windows_io.replace_windows on the owning shard.

```sh
d=research/work-items/RE-006-i3915-entry-levels-link
python3 "$d/link.py" >work/entry-levels.log
diff -u "$d/offline.log" work/entry-levels.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_orderbook_serde_types_115
make verify catalogue-check
```

Next compare the enclosing Book writers at 0x5914390 and 0x5914a90
against these two tuple paths, keeping collector identity separate.
