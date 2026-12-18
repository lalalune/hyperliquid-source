# RE-010 #3920 · MainOrHip3 JSON dispatch and the Hip3 variant

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs, exclusive ends. No gate request.

## Evidence

| Reader | Extent | FDE / LSDA | Raw | Outside fields |
|---|---|---|---:|---:|
| MainOrHip3 JSON | 0x449f8d0..0x449fc06 | 0x12a5e98 / 0x33b750 | 714/822 | 710/710 |
| Hip3 struct variant | 0x3fac2d0..0x3fae5dc | 0x12828f4 / 0x31acfc | 8294/8972 | 8254/8254 |

The caller loads four names at 0x648a368 and six at 0x648a3a8.
Its call at +324 reaches the previously compared Main reader 0x3f8b430.
The call at +386 reaches 0x3fac2d0. The latter takes limits, schema,
state, hip3_backstop_liquidator_state, ss and df in that order. Its
two calls to the schema decoder at 0x3ffbbf0 have fields +1414 and
+2873. The dispatcher, both variant symbols and the schema calls
are linked in one object set. Only the two intervals above receive credit.

The variant's four map defaults in the derived sequence and object
readers split three ways to 0x3f13310 via the accessor slot 0x647b330
and once to inlined TLS. At 0x3fad894 the linker replaces
`48 8b 35 00 00 00 00` with `48 c7 c6 b0 fb ff ff`. The load repeats
at 0x3fae167 after the indirect call through 0x64e1c98 to 0x5c9fd80.
The same KEYS symbol and -1104 displacement occur twice in 0x3f1a8a0.
The separate accessor calls 0x3f11000. Identifying the inlined site
as the missing backstop state on sequence input is an inference from
the matched Rust and compiler callsite, not a runtime observation.

## Rebuild and controls

From the repository root on Linux x86-64, Python 3 with pyelftools
0.33 and Rust 1.95.0, run

~~~sh
p=research/work-items/RE-010-dex-hip3-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" >work/dex-hip3-json.log
cmp "$p/offline.log" work/dex-hip3-json.log
~~~

[Driver](census.py) copies the MIT [batch 12 harness](../RE-007-node115-dex-registry-identity-batch-12/harness/)
at 16a85d6485, tree b696ee2c9d9db3ca82aa5130c20da2f12bbe4c9d.
It selects the repository's serde_json 1.0.152 in the path patch,
dependency and lock. The 1.0.154 control gave the same two text
matches but the read.rs panic location at 0x647dd08 and 0x648c940
was 597 vs 570. Remapping the vendor prefix and using 1.0.152
reproduces the full path, line and column. All Rust source and the
other dependency assumptions including the allocator-api2 projection
are unchanged. Offline locked Cargo, five jobs, release ThinLTO,
checked overflow, v0, save-temps, import limit 70, line tables on
alt_state_decode. No captured or probe executable runs.

[inline.txt](inline.txt) is a compiler input. The three requests use
LLVM callsite strings from the same harness with the final rustc flags
replaced by `-C llvm-args=-inline-cold-callsite-threshold=56 -C llvm-args=-pass-remarks=inline`.
They select LocalKey::with and Storage::get_or_init_slow for the
backstop visit_seq default and keep hashmap_random_keys out of the
slow helper. The last request reverses the observed inlining decision.
These are code generation controls selected by comparison. They do
not establish original flags. In 1.0.154 trials no replay gave 8917
bytes, a global cold threshold of 56 gave 9569, and only the two
positive requests gave 9018 with getrandom inlined one level further.

[bodies.bin](bodies.bin) stores unlinked STT_FUNC bytes.
[census.json](census.json) retains all raw differences, symbols, RELA
fields, CFI, LSDA and data checks. Only path-dependent .llvm numeric
suffixes in the report get stable ordinal names after symbol resolution.
The mask covers 206 four-byte fields and six checked TLS rewrite bytes.
Each field omission and a first-byte change fail. Changed descriptor,
call and TLS operands survive masking but fail target-derived placement.
All 29 switch entries, 24 data objects including both field tables and
Expected vtables, the GOT targets and the unwind import are checked.
The two FDEs share CIE 0x103d604. The [log](offline.log) reports 40
additional matching bodies with unwind checks and no extra registrations.

## Limits

The six extent misses are peek_error, another JSON error helper,
Hip3Schema, two drop helpers and StrRead parsing. Two jemalloc exports
are external. The placements are taken from #115, not predicted by a
complete linker build. Transitive calls, indirect behavior, wider data,
source type identity and full component scope remain open. Next compare
the nested schema reader's cleanup paths at 0x3ffbbf0, 7578 vs 8676 bytes.
