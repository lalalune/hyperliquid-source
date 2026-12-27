# RE-011 #3917 · Finished withdrawals using the published rmp-serde

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The ELF is read only as data. Neither the node nor the probe is executed.

## Does 0x413b390 require the added inline attribute?

No. The [exchange harness](../RE-002-node115-state-sequence-writers/harness/)
with unmodified rmp-serde 1.3.0 produces the complete 1,445-byte
`collect_seq` instance over `L1Map<UserNonce, Time>`. Its unlinked code has
the previous source digest
`a1980143890a61cb0c2a424c0820d9f3203238f42ee0a4ab0e658984f7f78551`.
The [report](writer.json) retains the raw object bytes and demangled symbols.
The FDE, CIE, personality and exception table compare equal. This resolves
the edited-library objection for this writer in the
[identity review](../RE-011-i3917-bridge-identity-closure/).
It does not reconstruct the original build configuration.

## Compiler and input evidence

The [previous experiments](../RE-011-i3917-bridge-withdrawal-config/)
produced 1,455 or 1,429 bytes. They moved the serializer configuration
reads before the allocation or lost the flag mask. This probe keeps
the allocation at +211, the reads at +231, +235 and +244, and the
`0xff0101` mask at +248. Offsets are decimal from 0x413b390.

[The build](build.sh) separates the crate and link optimization levels.
It uses rustc 1.95.0 with three codegen units on the exchange binary,
overflow checks, the r-spot feature and v0 mangling. Rust emits ThinLTO
bitcode for the linker plugin. The binary crate uses optimization
level 2 with a final LLVM argument promotion pass. The bundled rust-lld
uses level 3 with traps on unreachable code and no extra traps after
noreturn calls. This leaves the two-byte trap after the overflow call
and the single signed test in the unwind cleanup. These are experimental
settings chosen after comparing the machine code.

The lock uses rmp 0.8.15, indexmap 2.10.0 and serde_json 1.0.152.
The build authenticates the four cached archives including rmp-serde
and rechecks their unpacked files after compilation. Only the probe
manifests and lock change. The host Clang emitted jemalloc bitcode that
rust-lld rejected with `Invalid record`. The build uses GCC and
`-fno-lto` for native C instead. No allocator stub or ignored unresolved
reference is needed.

## Placement and limits

The earlier census supplies the destinations. For the eight indirect
calls the verifier also checks the four observed GOT slots against the
ELF relative relocations. LLD emits GOTPCRELX (41) for the former
GOTPCREL (9) fields. The comparator accepts only the original indirect
call instruction bytes and fills just the four-byte displacement in
each case. The other fields are 12 direct calls and one PC-relative
Location. Its compiled filename is checked against the end of the path
in #115 and the line and column must match. The result over
`0x413b390..0x413b935` is
`0471c59a2cde8be76fb05a22996869b06f320eb72940f082b3f8c24b7c1dcfee`.
These placements are evidence from #115. The linker did not independently
predict them.

Of ten distinct direct Rust helpers in the same output, seven agree
outside their own four-byte relocation fields. Three have different
extents. This comparison does not attest helper destinations or unwind.

| Destination | Helper | Build | #115 |
|---|---|---:|---:|
| 0x3d50270 | write_array_len | 675 | 713 |
| 0x37cbe90 | BTreeMap iterator next | 521 | 553 |
| 0x41d2f90 | buffered UserNonce element | 278 | 290 |

The existing registration and its historical inputs are preserved.
No new window, owner, gate or whole-node equivalence is claimed.

## Reproduce offline

Use two unused output paths, rustc 1.95.0 for Linux x86-64, GCC,
GNU binutils, the cached Cargo archives and Python with pyelftools.
The build also needs the usual jemalloc build prerequisites.
The [log](offline.log) records both fresh checks.

```sh
p=research/work-items/RE-011-i3917-bridge-withdrawal-thinlto
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/withdraw-a
bash "$p/build.sh" work/withdraw-b
python3 -B "$p/verify.py" work/withdraw-{a,b}/objects
```

Without objects the verifier checks the saved row, placements and nine
negative controls. Fresh objects are needed to recheck the compiler
output, helpers and unwind. Use `--write` with one object directory
to regenerate writer.json.
