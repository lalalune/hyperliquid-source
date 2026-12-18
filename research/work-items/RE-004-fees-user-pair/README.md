# RE-004 #3913 · How is a user and fee state pair read?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 90570199e7. Static analysis, ELF VAs with exclusive ends.
New dependency window for the reader only. The [cleanup](../RE-004-fees-user-cleanup/)
and [nested rate state](../RE-004-fees-user-state-rmp/) have separate
records. No first-party or acceptance change.

## Evidence and interpretation

The indexed direct caller 0x2b4c770 calls 0x1b6e480..0x1b6f16c at
0x2b4c8d4. At 0x1b6e674 the reader calls 0x1a03ff0 with a 20-byte
address destination. The second read at 0x1b6e929 goes to 0x19bdf20.
The output copy at 0x1b6f0c0 requests 248 bytes. Three unwind paths
call 0x1882570. The independent cleanup model links those calls to
a 224-byte record containing two maps. The pair build produces the
same 72-byte result cleanup and 172-byte record cleanup.

The inferred type in [row.rs](row.rs) is (User, FeeUserState), where
FeeUserState is the record named UserState on the wire. The nested F
field uses Option of UserFeeState. The symbol and vtable evidence
distinguish the tuple visitor from its field and numeric methods.
The 32-byte Expected tables at 0x641d970 and 0x6435090 both point
at 0x26a13d0 via +24. The object formatter matches all 25 bytes
after placing its reference to "a tuple of size 2" at 0x5f3f54.
The tables are bound by caller even though they hold the same data.

## Static comparison

FDE 0x10a0aec and the optimized STT_FUNC both span 3308 bytes. 3137
agree raw. All agree after S + A - P at 12 PC32, 16 PLT32 and 16
GOTPCREL fields. The dispatch area at 0x584494 has two bases (+0 and
+900), 243 entries and 26 distinct destinations. Each agrees with
the object PC32 addend and a decoded instruction boundary. The numeric
method uses 0x64e43b8 to reach 0x3405560. The verifier checks the
memcpy GLOB_DAT, RELATIVE targets, three decode.rs panic line and column
pairs, source suffixes, short read string, personality, CFI and all
48 LSDA bytes at 0x1b9fc8. Build path prefixes differ.

The same two builds place all 67 fields in 11 supporting functions
(2214 bytes). This includes the error cleanup via 0x189e140, whose
206 bytes now agree with five placements. The smaller cleanup-only
context produced 170 bytes. The short read pointer in the numeric
helper is at 0x64622f0, distinct from the reader's 0x641ccb0.
[census.json](census.json) records both raw sides including failures.
The 0x1a03ff0 address helper measures 2083 versus 2078 bytes. The
0x19bdf20 state reader measures 8347 versus 8991. The simplified Wei
and ScaledVlm models and map implementation are layout hypotheses.
No helper attribution follows merely from the matched pair reader.

0x31375b0 and 0x4aae500 share the instruction shape. Their first
direct calls reach 0x384a040 and 0x58a67f0 instead of 0x265a4f0.
Neither is registered here. The verifier rejects 26464 single-bit
corruptions, 44 shifted bindings, two shifted extents and 21 changes
to dispatch, strings, dynamic slots or unwind data. Transitive
helper bodies, indirect callers and whole-component identity are open.

## Reproduce

Use Linux x86-64, Python 3.12, Capstone 5, GNU nm and Rust 1.95.0.
[build.sh](build.sh) assembles model.rs under ignored work from the
repository's RE-008-alt-pair-contexts address and map code, defaulted
fee types in RE-004-fees-trial-reader and row.rs. It hashes the result
and uses the locked token-info-writers dependencies offline with
chrono/alloc. Two ThinLTO builds retain the same Rust entry points.
Only independent Rust tests execute. Empty maps and arrays, tuple
length, defaulted rates, unknown and duplicate fields and malformed
nested input are model controls. See [build.log](build.log) and
[offline.log](offline.log). From the repository root run

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-user-pair
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$p/census.py" --write`. The [four-unit build](../RE-004-fees-user-record/)
resolves the mismatch at 0x19bdf20 with the same model. The address
reader at 0x1a03ff0 still needs a separate comparison.
