# RE-009 #3910 · L4 snapshot key selectors

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Only the
independent Rust tests ran. The captured executable was never run.

The two lower-address leads belong to **info-api**. The call sites and signed
RIP displacements in the dispatcher and worker chain establish ownership.
The shared snapshot layout and an earlier storage label for a library
specialization explain why they came up in the #3910 search. They supply
no new storage-component bytes or completed gates.

| #115 FDE | Rust extent | Raw equal | Equal outside relocations | Result |
| --- | ---: | ---: | ---: | --- |
| `0x22b6070..0x22b6215` | 421 | 385/421 | 381/381 (10 fields) | info-api selector |
| `0x22b6220..0x22b6481` | 609 | 571/609 | 565/565 (11 fields) | info-api selector |
| Total | 1,030 | 956/1,030 | 946/946 (21 fields) | Two full FDEs |

Both selectors come from **one** Rust build, at `0xb1600` and `0xb17b0`.
The 432-byte entry spacing and the eleven `0xcc` bytes between functions
match separately. The two windows exclude that alignment gap.

## Ownership and observed data flow

The two 521-byte dispatchers load source locations through `0x642cd30` and
`0x642cd18`. Both RELATIVE addends are `0x4318ae`, a 36-byte
`info_server/src/save_l4_snapshots.rs` at line 51, columns 80 and 45.
The checker follows each callback LEA, its push as the third stack argument
and the destination of the adjacent worker call. It independently verifies
the six prior registry bodies by digest and FDE extent.

| Dispatcher | Callback copy | 2,099-byte worker | Selector |
| --- | --- | --- | --- |
| `0x273bb10` | `0x2785d10` (176) | `0x22b6490` | `0x22b6070` |
| `0x273bd20` | `0x2785d10` (176) | `0x22b7d50` | `0x22b6070` |
| `0x273bb10` | `0x2774990` (168) | `0x22b7510` | `0x22b6220` |
| `0x273bd20` | `0x2774990` (168) | `0x22b6cd0` | `0x22b6220` |

The six saved registers, 0x2a8 local bytes, return address and two earlier
arguments put the callback at `rsp+0x2f0`. Each worker loads that argument
and forwards it in RCX at +0x1d7, +0x1f2 and +0x286. Scanning all .text
bytes for E8/E9 candidates to either entry yields these twelve calls only.
No dynamic RELATIVE slot points at either selector. Indirect consumers
outside this chain remain possible.

The input stride is 200. A 20-byte key starts at +0 and a 176-byte body at
+24. In the 609-byte function the projection is invoked at `0x22b62ae`
or `0x22b6335` according to the flag. The zero-tag variant retains the
key at +8 and writes the projected record at +32. Tag one writes the
record at +8. The 168-byte projection fits a 200-byte output slot and
reuses the source allocation. The 176-byte projection requires 208-byte
output slots. The wider caller checks the allocation bound
`0x9d89d89d89d89d`, uses a dangling pointer of 8 for zero elements,
and calls the previously reconstructed [403-byte fold](../RE-005-node115-storage-snapshot-fold/README.md).

## Reconstruction and qualification

`probe.rs` uses a single Rust map/collect expression and the repository's
[ownership model](../../../src/node115-db/src/snapshot.rs) for the 168-byte
record. The trailing word, key spelling and field types are modeling
choices. The callback bodies and consuming offsets constrain widths and
ownership. They do not recover business names, serde or a storage schema.

The four-codegen-unit control emits a 418-byte wide function and an 86-byte
narrow wrapper. Both fail the extent check. In the control the wide path
computes the output allocation size after the empty-input test. The target
computes it before the overflow branch and preserves the size across malloc.
The narrow control retains a call to `alloc::vec::in_place_collect::from_iter_in_place`.

Both builds use the same Rust source, vendored tikv-jemallocator 0.6.0,
opt-level 3, overflow checks and Rust's bundled LLD with linker-plugin
ThinLTO. To reproduce the target call boundaries and code generation the
comparison uses two explicit optimization settings.

1. Query LLVM 22.1.2's `thinlto<O3>` pass schedule with `opt`. Check the
   unmodified schedule's SHA-256. Insert one stock `instsimplify` pass
   immediately after the first `jump-threading` pass for the entire link.
   This makes the multiply available on both allocation failure paths.
2. Obtain the narrow collector's mangled name from the control binary
   and apply LLVM's `alwaysinline` attribute to that library specialization.

The actual compiler commands for both builds are in `offline.log`.
These are comparison settings. Original build flags remain unknown.
All compared excerpts come straight from linked Rust ELF symbols.
No target bytes or addresses enter compilation and no source, IR or
emitted operands are patched.

`records.json` records both FDEs and both Rust excerpts, the applied flags,
all emitted .rela.text records in the compared functions, resolved source
and target call destinations, and separate CFI and LSDA bytes. The CFI
comparison drops only trailing zero padding. The mask covers only four
bytes per linked GOTPCREL or PLT32 operand. The ten wide operands include
the allocation error helper, malloc, fold, reserve and drop paths. The
eleven narrow operands cover memcpy, record and iterator drops, both
in-place guards and unwind handling. Shared source drop, panic and unwind
destinations agree between the two functions. The checker corrupts every
operand individually and requires destination verification to reject each
masked difference. It also rejects an instruction change, truncation and
altered exception metadata in each function.

Both copy callbacks and the linked cleanup and allocation helpers match
their respective full extents outside compiler relocations. None is
registered here. These supporting matches leave transitive operand
placement open. The two selectors establish no whole-ELF or runtime
equivalence. The complete L4 snapshot flow and all storage acceptance
gates remain separate obligations.

Prior work includes the [dispatchers](../RE-012-i3921-save-l4-wrappers-and-ctor/README.md)
and [four workers](../RE-015-node115-info-api-identity-batch-2/README.md).
The baseline ELF reader is shared with the
[snapshot vector packet](../RE-009-i3910-a-snapshot-vectors/README.md).

## Reproduce

From the repository root on Linux x86-64, use Python 3, rustc 1.95.0 with
its `llvm-tools-preview` component, vendored crates and the matching captured ELF.

```sh
d=research/work-items/RE-009-i3910-selector-pair
python3 "$d/check_pair.py"
CARGO_BUILD_JOBS=1 python3 "$d/check_pair.py" --rebuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The rebuild also exercises both flag choices, empty and nested inputs,
projection panics, offsets, order and ownership in four offline tests.
`offline.log` preserves the compiler invocations and checks on Boat Linux.
The workspace prefix appears as `<repo>` in that log.
`disassembly.txt` contains GNU objdump 2.42 output for the complete
target and rebuilt selectors and both rejected controls. The rendering omits angle-bracket symbol
annotations, retaining addresses, raw bytes and operands. No normalization
of instructions, padding or local control flow is allowed in the comparison.

The local `storage-selector-pair.json` records the comparison at the time of the probe.
The shared registry already has these extents. The integration updates those
entries in place and retains the previous compiler comparison. The local
file is excluded from the registry to prevent duplicate credit.
