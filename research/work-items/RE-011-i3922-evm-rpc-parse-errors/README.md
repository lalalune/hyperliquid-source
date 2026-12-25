# RE-011 #3922 · Positional Bytes and two jsonrpsee parse diagnostics

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This non-UI change adds three dependency comparisons under `evm-rpc`,
`vendored-crates`. The node and the independently compiled probe were
never executed. No milestone or first-party implementation credit.

## Which failure paths do the compiled RPC callers use?

[The static replay](offline.log) checks 19 previously compiled caller
FDEs from six RE-011 packets. The checker decodes their instructions,
compares each full target digest and joins each call operand with the
corresponding recorded compiler relocation. The 53 calls split as follows.

| Destination | Caller operand | Calls | FDE bytes | Equal raw | Fields |
|---|---|---:|---:|---:|---:|
| `0x173f540`, `ParamsSequence::next::<alloy_primitives::Bytes>` | direct | 1 | 1,127 | 1,030 | 25 |
| `0x2f1dfe0`, `log_fail_parse` | GOT `0x64e21b0` | 33 | 498 | 436 | 16 |
| `0x2f1e1e0`, `log_fail_parse_as_object` | GOT `0x64e21a8` | 19 | 351 | 295 | 14 |

The [eth_sendRawTransaction poll](../RE-011-node115-evm-rpc-identity-batch-10/)
at `0x16b3dd0` uses all three functions. Its direct call instruction at
`0x16b3feb` reaches the positional reader. That reader accepts comma or
opening bracket, consumes a closing bracket by emptying the cursor, and
uses the stream offset to trim the remaining input. Its failed decode
clears the cursor, while its invalid-prefix branch preserves it. The
missing-argument branch constructs "No more params". The linked panic
records identify `jsonrpsee-types/src/params.rs` lines 183 and 194.
The [earlier reader analysis](../RE-002-node115-dep-vendored-crates-jsonrpsee-types-proof/)
located these records. Here the full extent matches the Bytes specialization.

The two diagnostics reference distinct debug events in
`jsonrpsee-core/src/proc_macros_support.rs` at lines 9 and 14. Both use
a single `message` field. The first keeps the optional modifier, argument
pattern, type and error as separate inputs. Its field metadata at
`0x6461a50` points to `0x64f3ca8` and back. The object error instead uses
`0x6461b00` and `0x64f3cc0`. Both original callsites and their interest
loads at +16 agree. The [prior tracing study](../RE-002-i3929-elf-tracing-cycles/)
compared these functions as evidence for data storage. Only the three
code windows above are registered here. The caller set is bounded and
does not imply that all callers in the ELF have been identified.

## Compiler and comparison

The [Rust harness](harness/src/main.rs) retains four typed function
pointers. The extra `Params::one::<Bytes>` root allows sharing of error
conversion code. Public MIT-licensed jsonrpsee-core and jsonrpsee-types
0.26.1 are pinned in [Cargo.lock](harness/Cargo.lock) with alloy-primitives
1.6.1, serde_json 1.0.154, tracing 0.1.41, tracing-core 0.1.34 and log
0.4.35. The tracing/log feature choices follow the
[tracing census](../RE-002-i3929-h2-tracing-log-census/). New code is MIT.

[build.sh](build.sh) uses rustc 1.95.0, release optimization, ThinLTO,
overflow checks and 16 codegen units on the binary crate. An exploratory
build leaving the binary unit count at its default gave a 1,102-byte
reader (SHA-256 `17da6f47b44d845a3a8438f44a77cb2eae7354743d27e46752bb852130df5ec5`).
The same experiment retained both matching log helpers. These choices
show one compatible build context. Original compiler options, crate
versions and the complete dependency graph are still unproven.

[objects.py](objects.py) reads only post-ThinLTO relocatable objects of
the selected link. Each compiler function occupies its entire named
section and has its own FDE. [bodies.bin](bodies.bin) contains these
unchanged bytes before link. [records.json](records.json) retains the
symbol names, offsets, relocation types, addends, raw differences, unwind
bytes, absolute data edges, addresses and caller references.

[verify.py](verify.py) checks all 1,756 bytes outside the 26 PC32, eight
PLT32 and 21 GOTPCREL four-byte fields. Five additional bytes happen to
agree within the fields. All 55 fields must correspond to decoded operands.
The checker resolves their destinations, including the import names
`memcpy` and `_Unwind_Resume`, and compares 24 supporting static objects
(1,121 bytes, 25 absolute edges). It checks FDE lengths, extents and
instruction bytes, ignoring only the CIE offset, relocated start and
optional LSDA pointer. The reader's full 76-byte LSDA agrees. The two
diagnostics have none. The 24 controls target instruction corruption,
extents, field omission or retyping, unwind changes, call redirects,
interest displacement, cyclic data, vtable methods and source coordinates.

## Limits and helper checks

[helpers.py](helpers.py) compares the linked probe's 17 directly referenced
function symbols and four methods reached through the two vtables.
[helpers.log](helpers.log) keeps all comparisons, including negative results.
Fifteen of 21 have equal length and bytes outside the original linker's
four-byte fields of types 2, 4, 9, 41 and 42. There are six size differences.

| Helper | Probe bytes | Node bytes |
|---|---:|---:|
| `StreamDeserializer::next` | 496 | 500 |
| `ErrorObject::owned` | 707 | 416 |
| `invalid_params` | 338 | 419 |
| `__is_enabled` | 409 | 413 |
| `_rjem_malloc` | 178 | 194 |
| `_rjem_sdallocx` | 152 | 165 |

The 14-byte `private_type_id` method agrees outside its displacement,
but the 16-byte constant differs from the one at `0x453670`. The
indirect call through `[rbp+0x20]` in the reader cleanup remains dynamic.
No additional helper or data window, transitive equivalence, runtime
behavior, RPC parity or whole-node identity is claimed.

## Reproduce

Use Linux x86-64 with the locked crates cached, Rust 1.95.0, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. [Two clean builds](rebuild.log) agreed
on complete probe ELF and source-only comparison records. Linked probe
addresses and digests may vary by machine or directory. The unplaced
object evidence and target comparisons must reproduce.

```sh
p=research/work-items/RE-011-i3922-evm-rpc-parse-errors
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff -u "$p/offline.log" -
python3 -B tests/test_evm_rpc_i3922_parse_errors_115.py -v
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
for d in work/parse-errors-a work/parse-errors-b; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/verify.py" --objects "$d/objects.json"
  python3 -B "$p/helpers.py" "$d/release/rpc_parse"
done
cmp work/parse-errors-a/objects.json work/parse-errors-b/objects.json
cmp work/parse-errors-a/release/rpc_parse work/parse-errors-b/release/rpc_parse
```

Use `--write --objects FILE` to regenerate the selected excerpts,
records and [registry shard](../../byte-windows/evm-rpc-parse-errors.json).
