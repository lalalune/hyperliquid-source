# RE-001 #3929 worker 42: residual printable-byte copy function

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `e1809c5c0` (available coordinator/w14). Component under investigation:
Info API mapped inventory; **ownership remains unresolved**. Only this new
packet changes. No test, implementation, registry, generated data or old packet
was modified. All addresses below are ELF virtual addresses.

## Blocker disposition

The assigned failure at coordinator 7d372a5f08 does not reproduce on the
available branch: both tests in test_info_api_mapped_inventory_115.py pass,
including the existing verifier's seven corruption controls. The branch head
already records an inventory refresh. focused-before.log retains the actual
unchanged regression result; no historical Git object is required to replay it.
No test weakening or expected-value refresh is warranted. Under the assigned
fallback, this packet recovers a distinct residual function body instead.

Prior-records.txt preserves the negative ownership evidence: the mapped
inventory calls 0x2ef4190 a bracketed Info API residual, while the later residual
ledger labels it first-party:assets. Neither is proof of source ownership.
A focused repository search found those three address records but no existing
body recovery. Current byte-window registry has no overlapping window; replay
checks that independently and fails if this changes. This is body recovery of
an affected inventory candidate, not a new ownership or coverage claim.

## Observations from the full 255-byte body

The actual .eh_frame FDE is [0x2ef4190, 0x2ef428f). Independent pyelftools
parsing and a complete Capstone decode establish 75 instructions, with every
local branch landing on a decoded boundary. records.json retains all bytes,
file mapping and decoded instructions; disassembly.txt is GNU objdump output. Trailing display whitespace in that
file and prior-records.txt is stripped; instruction bytes are unmodified.
No normalization or transplanted implementation is used.

* Entry preserves output RDI and context RSI. The call at 0x2ef41ad passes
  stack output, original RDX, original RCX and original RSI to 0x2f04a70.
  That callee's semantics are not recovered here.
* Stack result word equal to 2 rejects; otherwise its low 32 bits must equal
  1. These are different-width comparisons, not an assumed Rust enum layout.
* Index [rsp+0x10] must be below [context+0x28]. Failure calls the helper
  through 0x64df620 with Location address 0x6460fb8. The selected record is
  [context+0x20] + index*0x68. Bytes pointer and length are at +0x20 and +0x28.
* Each byte c is accepted exactly when unsigned 8-bit (c-32) < 95 or c == 9.
  Thus tab and printable ASCII 0x20 through 0x7e pass; DEL, controls other than
  tab and all high bytes reject. The loop reaches rejection before allocation.
* Rejection writes only 0x8000000000000000 at output+0 and returns the output
  pointer; this body does not initialize output+8 or output+16 on that path.
* Empty input bypasses scanning and allocation and stores (0, 1, 0) across
  output offsets 0, 8, 16. Nonempty accepted input must have a nonnegative
  signed length; negative length calls 0x64df498 with RDI=0.
* The nonempty path calls 0x64df480 with the length, tests returned pointer
  for zero, and calls symbol-resolved memcpy through 0x64df508 with that
  pointer, original bytes pointer and length. It stores (length, pointer,
  length). Null allocation calls 0x64df498 with RDI=1 and RSI=length.

Relative helper targets are pinned in records.json and checked against actual
relocations; memcpy is separately checked as R_X86_64_GLOB_DAT, symbol memcpy.
Bounds/error call fallthrough appears in linear code, but divergence is not
proved here. The returned layout resembles an optional owned byte vector;
that type name and the allocator/error helper roles are inferences.

## Incoming call context

The direct caller FDE [0x2ed92e0, 0x2ed93f5) calls at 0x2ed9302.
Its RIP-relative LEA at 0x2ed92f3 resolves to 0x641e34, the twelve bytes
`content-type`; ECX is 12, RDI is stack output and RSI retains caller input.
Replay verifies the caller FDE, all 20 bytes of this setup and call, and the
literal against the ELF. Together with the printable/tab predicate this
supports a header-value lookup/copy interpretation, not a named source type.
The whole .text E8 candidate scan (validated against FDE instruction decoding)
found this one direct incoming call and no relative relocation to the entry.
Other forms of indirect references remain unexamined.

## Evidence and controls

Run from repository root:

```
python3 -B research/work-items/RE-001-i3929-w14n42-ascii-copy/replay.py
python3 -B tools/run_tests.py tests --only test_info_api_mapped_inventory_115.py
make verify
```

The replay authenticates the entire ELF, exact FDE and absence of overlapping
FDEs, all body bytes and instructions, helper relocations, and current registry
non-overlap. It evaluates the byte predicate for all 256 values (96 accepted,
160 rejected). Five in-memory corruptions to the subtraction, upper bound,
tab constant, record stride and rejection sentinel must each be rejected by
the instruction analyzer, without relying on the whole-file hash. These are
static checks, not execution of captured instructions. No LFS or network use.
Tool versions are retained in versions.txt and doctor.log.

Additional discovery commands: make doctor; make verify; make index;
python3 -B tools/fde_extents.py --release 115; focused rg for 2ef4190;
objdump -d -M intel --start-address=0x2ef4190 --stop-address=0x2ef428f
artifacts/node/115/hl-node. Ignored indexes remain under work/. xref_scan.py
retains the bounded-target direct-call/relative-relocation search; xrefs.txt
records its scope and the one decoded direct caller. It does not establish reachability.

## Limitations and next question

No independently compiled Rust equivalence, target execution, wire behavior,
production integration, full-component denominator or gate advancement is
claimed. Full regression is reserved for the coordinator. Existing full-scope
gates remain unchanged. The exact source owner, lookup contract, indirect
incoming references, allocator details, helper divergence and unreachable-code
possibility remain open. Next trace the caller into the HTTP response path before assigning source
ownership to Info API or assets.

During evidence preparation an ignored exploratory script named inspect.py
shadowed Python's standard module and caused an import failure. Renaming that
local scratch script fixed it; no shared environment/tool change was needed.

## Final validation

make verify passed (10,894 manifests / 80,032 entries before adding the final
validation logs); make reproduce reproduced both retained inventories. Focused
regression: 2/2 tests passed unchanged. replay.log records the binary checks
and 5/5 rejected mutations. The completed manifest was checked independently
for all files, and git diff --cached --check passed after stripping display
whitespace. No full suite was run.
