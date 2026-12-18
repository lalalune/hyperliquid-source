# RE-001 #3929 · Staking epoch defaults and the seven inventories

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Reference revision
`f4f914116abf294a168f9a7126805fde0849af4c` plus this lane's deployer and
AgentTracker registrations. No gate change requested.

## Evidence

The [state decoder probes](../RE-008-alt-state-type-decoders/README.md)
had a 10,087-byte Staking reader. The [batch 9 DEX harness](../RE-007-node115-dex-registry-identity-batch-9/harness/l/src/lib.rs)
instead builds the 9,999-byte form with an incorrect one-hour default. In
both branches the compiled immediate is 10 0e 00 00. All three target
instances have `be 00 1e f8 bb` at +0x1a5b and `bf 00 1e f8 bb` at +0x1a81.
The 32-bit immediates give 3,153,600,000 seconds, or 100 times 365 days.
The first follows a comparison of r13d with 4 for the short sequence.
The second uses test r8,r8 and cmovne rdi,r8 to retain a supplied
nonzero map field. The six
field strings, including epoch_duration_seconds and allowed_validators,
match the Staking schema. The four invalid-length paths use the 30-byte
description “struct Staking with 6 elements” and an Expected table with
null drop, size 16, alignment 8 and method 0x5c4f180. This supports the
checkpoint default. It says nothing about the duration in a populated state.

| Reader | Direct call sites | Raw equal | Equal outside fields | First map target |
| --- | --- | ---: | ---: | --- |
| 0x1989970 | 0x1851851, 0x18bd14d | 9,389 | 9,347 | 0x19292c0 |
| 0x31cf310 | 0x2fd8459, 0x3042f8d | 9,372 | 9,347 | 0x33bc7b0 |
| 0x4963c70 | 0x48290c1, 0x4890b1d | 9,388 | 9,347 | 0x4b16b30 |

[Raw comparison records](census.json) include the enclosing callers,
instruction bytes, source and target hashes, operands by decimal field
offset, and the complete differing byte lists. [The object body](bodies.bin)
is the post-ThinLTO STT_FUNC. Two independent builds with the revised
default agree. The original build differs at precisely the eight immediate
bytes. The only exclusions are four bytes each at 65 PC32, 67 PLT32 and
31 GOTPCREL relocations. The replay checks five jump tables per reader,
constant bytes, GOT resolutions, decode.rs Locations and the four Expected
pairs. It rejects a shifted reader, shifted calls, an interior entry and
bit flips in both defaults and the first and last unmasked bytes. The
last four bytes themselves are the final GOT displacement.

The linked Rust symbol and all three captures have the same 63 bytes of
encoded FDE instructions and padding and the same 328 bytes starting
at the LSDA, including a 314-byte call-site table. The final seven bytes
after the call sites are compared without interpreting their types. The decoder
checks the FDE PC, full range and LSDA via signed relative pointers.
The CIE agrees except for the personality pointer field. That binding,
the physical PC and LSDA displacements and the CIE offsets are outside
the comparison. No captured executable was run.

## Implementation and comparison

[Helper comparisons](helpers.json) resolve 106 symbol operands to 37
distinct FDEs per reader. The vtable adds one indirect method. All 38
have registered windows at the reference revision. Independently following
the fresh object symbols gives these results for the 37 direct, GOT and
address references. The two _Unwind_Resume calls to 0x63f0a50 are separate.

| Reader | Qualified | Different bytes | Different lengths | Outside scanned objects |
| --- | ---: | ---: | ---: | ---: |
| 0x1989970 | 29 | 1 | 2 | 5 |
| 0x31cf310 | 27 | 3 | 2 | 5 |
| 0x4963c70 | 28 | 1 | 3 | 5 |

For example, 0x1801a30, 0x2f85ea0 and 0x47d8ce0 reproduce as 1,936-byte
Staking sequence visitors. The EpochState readers are 6,004 bytes against
6,638 compiled. The low validator tree drop at 0x246fa80 differs at 14
unmasked bytes. The upper set reader 0x48ce6a0 has 2,676 bytes against
2,920 built. These gaps remain even with prior alternate comparisons.
The compiler import limit of 70 is inherited from the batch 9 probe.
The production build graph, complete recursive data and callee identity,
link placement and whole-ELF equivalence remain unresolved.

## Inventory

[Inventory](inventory.tsv) joins the [original caller and data witnesses](../RE-001-node115-seven-component-closure/members.tsv)
by start VA with the [deployer](../RE-001-node115-deployer-pair/update.json)
and [AgentTracker](../RE-001-node115-agent-map-default/update.json)
updates. Window IDs identify registered evidence. The separate epoch_probe
column marks the three new comparisons. Only 0x1989970 enters fp-staking.
The other two have distinct callee and data targets and share the same
compiled source. No helper receives new credit.

| Component | Proposed ranges | Raw | Relocation only | No registration |
| --- | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 191 | 13 |
| evm | 571 | 168 | 304 | 99 |
| staking | 734 | 341 | 354 | 39 |
| dex-registry | 616 | 180 | 426 | 10 |
| l1-shared | 607 | 49 | 508 | 50 |
| info-api | 527 | 99 | 418 | 10 |
| evm-rpc | 161 | 10 | 131 | 20 |
| Union | 3,564 | 991 | 2,332 | 241 |

These counts retain the original ownership assumptions and registry
qualifications. Unrooted functions, competing owners, other indirect
targets and shared-source credit prevent a full denominator. Next isolate
the EpochState layout and drop differences at 0x1a44d90, 0x3056840 and
0x49f6b90.

## Reproduce

Run from the repository root on Linux x86-64 with materialized inputs
and Git history. Tools used were Rust 1.95.0, GNU binutils 2.42, Python
3.12 and pyelftools 0.33. Use fresh output directories. The build script
copies the locked harness and changes only the default name and value.

```sh
p=research/work-items/RE-001-node115-staking-epoch-default
(export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C llvm-args=-import-instr-limit=70"
 export CARGO_TARGET_DIR="$PWD/work/hip3-a"
 cd research/work-items/RE-007-node115-dex-registry-identity-batch-9/harness
 cargo +1.95.0 build --release --locked --offline -j4)
bash "$p/build.sh" a
bash "$p/build.sh" b
python3 -B "$p/compare.py"
python3 -B "$p/helpers.py"
python3 -B "$p/inventory.py"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use --write on each local Python script to regenerate its records.
Registration used the census command with --register and then make catalogue.
The staking shard retains its existing two-space indentation.
