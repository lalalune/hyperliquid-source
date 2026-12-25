# RE-001 #3906 · Tuple formatting and Vec<String> cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed on `0e3e82dc863748a8963b9d777163c718e658579f`. The two existing
[Wave 20 comparisons](../RE-001-node115-wave20-unattributed-a-census/README.md)
used layout-equivalent `clap_lex::RawArgs` stand-ins. This investigation identifies
the values at **two specific calls** as `Vec<String>` from ethabi tuple formatting.
Other possible uses of the same code remain open. No window or milestone was added.

## Evidence from the calls

The [field collector](../RE-010-node115-action-signer-entry/README.md)
at `0x16a0ff0` loads the borrowed parameter type formatter at `0x16a1088`.
The formatter, two array arms of the writer, and the tuple collector all use slot
`0x64e2158`, which points to `0x169d050`. In the writer's tuple arm,
the short form returns the five bytes `tuple`. The expanded form collects the
child strings, joins with a comma, then wraps the result in parentheses.

| Failure | #115 observation | Rust interpretation from the 16-unit objects |
| --- | --- | --- |
| Child formatter unwinds | At `0x169c3d5` the collector stores the initialized count at stack offset 16. The call at `0x169c3dd` goes to `0x169c740`. | Drop the initialized prefix, then release the whole allocation according to capacity. |
| Join unwinds | The landing pad at `0x169d460` passes the completed vector at stack offset 8. The call at `0x169d468` goes to `0x169cb60`. | Drop all member strings and the backing allocation. |
| Outer format unwinds | At `0x169d43e` cleanup reads the joined string at stack offset 64. | The vector was already released. Only the joined string remains. |

The compiler emits more than one function with the demangled name
`drop_in_place::<Vec<String>>`, including a 134-byte body. [Extraction](verify.py)
follows each caller's PLT32 relocation to its own defined symbol or section and
checks the zero-offset 124-byte STT_FUNC there. The collector operand at +302
and writer operand at +1049 resolve to the same unplaced bytes in different
objects. Both #115 FDEs use the same `_rjem_sdallocx` slot at `0x64df4a0`.
The trace checks that each child release uses its capacity and the final
deallocation uses 24 times the vector capacity, including partial initialization.

| FDE | Bytes | Directly equal | Equal outside four-byte fields | Fields | LSDA bytes / regions |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x16a1660` borrowed Display | 139 | 111 | 111 / 111 | 7 | 16 / 3 |
| `0x169d050` writer | 1,137 | 961 | 961 / 961 | 44 | 52 / 8 |
| `0x169c2b0` collector | 314 | 288 | 286 / 286 | 7 | 20 / 3 |
| `0x169c740` prefix cleanup | 124 | 116 | 116 / 116 | 2 | none |
| `0x169cb60` complete cleanup | 124 | 116 | 116 / 116 | 2 | none |

[Raw records](tuple.json) retain the compiler collector and drop models,
the three exception tables and ordered destinations. Each binding lists
the field offset and target address, then the referent for indirect calls.
The two drop functions share the same bindings. The formatter and writer
come from the [ParamType packet](../RE-001-node115-foundation-paramtype-display/README.md).
The collector's two additional direct matches are the zero high bytes at
+304 and +305 of its forward displacement. Helpers beyond these five FDEs
were checked as destinations, with no claim of recursive binary identity.

[Static interpretation](trace_tuple.py) uses #115 instructions from the writer,
collector and both cleanup functions. Child formatting, allocation, deallocation,
joining, outer formatting and unwinding are simulated. Injected failures enter
the landing pad selected by the target's exception table. The 25 cases cover
zero, one, three and five members, zero-capacity children, every prefix length,
the short form, successful expansion, join failure and outer format failure.
No captured executable ran. See [offline results](offline.log).

## Offline replay

Use the repository root, Python with pyelftools and the local #115 artifact.

```sh
P=research/work-items/RE-001-node115-foundation-paramtype-tuple
python3 -B "$P/verify.py"
python3 -B -m unittest discover -s tests -p 'test_foundation_paramtype_*_115.py' -v
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The original lock requests libc 0.2.192. Only 0.2.191 was cached locally.
The following reproduces the two offline builds in a scratch copy, leaving
the original harness and lock intact. Only the libc version and checksum changed.
Both builds reproduced the corresponding retained writer model. The one-unit
writer is 1,266 bytes and fails the 1,137-byte comparison.

```sh
D=$(mktemp -d work/paramtype-tuple.XXXXXXXX)
A=research/work-items/RE-001-node115-foundation-paramtype-display
cp -r "$A/harness" "$A/build.sh" "$D/"
cargo +1.95.0 update --offline --manifest-path "$D/harness/Cargo.toml" -p libc --precise 0.2.191
bash "$D/build.sh" "$D/p16" 16
bash "$D/build.sh" "$D/p1" 1
python3 -B "$A/replay.py" "$D/p16" "$D/p1"
python3 -B "$P/verify.py" --build "$D/p16"
```

The negative control `python3 -B "$P/verify.py" --build "$D/p1"` must reject
the single-unit writer. To regenerate only this packet's compiler export,
add `--write` to the 16-unit replay.
