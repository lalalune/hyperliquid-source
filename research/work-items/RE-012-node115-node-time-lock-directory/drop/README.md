# RE-012 #3927 · Which object do 0x5a69dc5 and 0x5a69e2b destroy?

Node-runtime, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 19ef4f833e053278c2f3e81ebfb6d29bbaa5d232. Static ELF virtual
addresses. The [placement](../placement/README.md) ended at two indirect
drops. This comparison follows the actual promoted wrapper symbol out of
the node object into base, through construction and both dispatch tables.
The [path-error study](../../RE-012-path-error-handler-115/README.md)
found the owned table via another caller. The
[time-error build](../../RE-001-node115-foundation-time-errors/README.md)
left the nested methods open. Neither prior comparison is counted again.

## Reproduce

From the checkout root on Linux x86-64 with cached dependencies, Python
3.12.3, Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0 (59807616e,
LLVM 22.1.2). Use fresh directories. No captured or probe execution.

```sh
set -eu
q=research/work-items/RE-012-node115-node-time-lock-directory/drop
for d in work/n73A work/n73B; do bash "$q/build.sh" "$d"; done
for opt in '' -O; do
    python3 -B $opt "$q/trace.py" work/n73A work/n73B >work/drop73-check
    cmp "$q/offline.log" work/drop73-check
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests.test_node_runtime_node_time_lock_directory_115 tests.test_node_runtime_i3927_relocations_wave3_115 tests.test_node115_time_lock_files
```

[build.sh](build.sh) reuses the MIT directory probe and licensed vendored
anyhow 1.0.86. Cargo.lock SHA-256
`6a374deeb295391c0edaeb01a2b2826744fa5068bb8796a36d45f9dbab762811`.
Release ThinLTO with overflow checks, save-temps, 12 base codegen units.
The retained function pointers keep both message forms, format_err and
the I/O drop reachable. Removing just the retain function's inline(never)
attribute in the exploratory build produced 108, 66 and 206 bytes for
the wrapper, formatter and I/O drop versus 115, 58 and 209 in #115.
These are probe parameters. The original compilation graph is unknown.

## Evidence

[trace.py](trace.py) repeats the directory placement including the caller
and LSDA checks. [records.json](records.json) preserves both code streams,
symbol edges, unwind records, data and pointers. Its keys are decimal VAs.
[offline.log](offline.log) includes the record digest and mismatches.

* In 0x5a69c10..0x5a69e57 the nonzero creation result reaches the
  wrapper by a PLT32 field at +251. The call returns at 0x5a69d0f.
  RAX is saved at RSP+8. On normal report return, and on entry to the
  report landing pad +0x210, the saved object is reloaded into RDI.
  Loading its first word into RAX and calling [RAX] selects slot zero
  at 0x5a69dc5 and 0x5a69e2b respectively.
* 0x1500b90..0x1500c03 passes the address of aligned stack arguments
  at RSP+16. The low bit tested at 0x150d956 is clear under the SysV
  ABI. Formatting uses 0x64df6e8 and 0x14cbdd0 forwards the owned
  String to 0x14cc590. The constructor copies the table pointer and
  message into the 80-byte allocation. The wrapper keeps that result
  across the separate 0x150c590 drop of the original I/O error.
* 0x63fa198 resolves by RELATIVE addend to 0x14cb790. With tag 2,
  0x1553950 cleans the lazy backtrace, referencing 0x1538cb0 for
  frames. A nonzero capacity at +56 triggers message release at +64.
  The outer release requests 80 bytes. The LSDA at 0x172f84 sends
  unwinding from the lazy drop to +66 for both releases and resume.
  The normal directory drop has a string cleanup pad at +549. An
  exception during the report pad's drop instead reaches +543.
* The odd arm ends in a direct tail jump at 0x150d985 to 0x14cbe40.
  It leads to 0x14cbfc0 and the adjacent 0x63fa1c8. Its 0x14cb660
  destructor releases 72 bytes without freeing a String buffer. It is
  a comparison control, unreachable for this aligned argument pointer.

| Dispatch | Borrowed Error | Boxed Error | Downcast | Compared constant |
| --- | --- | --- | --- | --- |
| Owned 0x63fa198 | 0x63f9a38 | 0x63fa0c8 | 0x14cba20 | 0x454c30 |
| Literal 0x63fa1c8 | 0x63f9858 | 0x63f9c90 | 0x14cbc60 | 0x4503e0 |

The two 16-byte downcast operands agree with their respective builds.
The wrapper type_id methods point to **four unequal constants** at
0x451f00, 0x455710, 0x454fa0 and 0x453f40. The mismatch survives even
though the methods place exactly. All four Error tables lead to Display
tables 32 bytes earlier. The literal's borrowed table has a null drop.
The two constructor families share boxed Debug, Display, source and
cause targets. The checker compares each source alias and counts each
target once.

## Results and limitations

Within the selected graph, 44 complete STT_FUNC sections correspond
to unique nonoverlapping FDEs, 2,785 bytes. Nine bodies agree raw.
The remaining 35 agree after placing 113 four-byte PC32, GOTPCREL or
PLT32 fields with addend -4. Raw equality is 2,365 bytes, including
coincidences in fields. All 2,333 bytes outside fields agree.
The destinations come from decoding #115, so placement checks relocation
consistency and does not predict a link. No masks beyond those fields.
Decoded CFI agrees throughout and object LSDA bytes agree where present.
The two previously compared Once callbacks are rechecked and excluded.
The wrapper traversal compares 21 data objects with 55 relocated
pointers. It checks each pointer with a shifted-destination control,
swaps the two destructor targets, flips a bit at every code position
and rejects both shorter and longer bodies.

These findings assume intact objects, returning constructors and the
observed ABI. Only the even arm connects to this directory. External
GOT callees, arbitrary dynamic I/O payloads, global link layout and the
report stand-in remain open. The directory's report Location still
differs at line 24 versus 146. No new registry credit or gate change.
Next isolate the wrapper type ID divergence across licensed dependency
builds and follow the independent caller drops at 0x5a6a5a2 and 0x5a6a5b7.
