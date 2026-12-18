# RE-012 #3911 | Which directory does the delay writer prepare?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base c4e583b495 with the [writer comparison](../drop/) from e7a1243543.
All addresses are ELF VAs. This extends the connected writer through the
previously unequal 209/210-byte directory routine. Shared Foundation,
storage and sysroot results are excluded from new registry credit.

## Observations

The 0x47718a0 drain calls the constructor through 0x64e0020. The
displacement at 0x14c3b30 +35 selects 0x64e0028 and [0x15020f0,0x15021c2).
The caller still has six fields in both images. The first five are GOT
displacements and the last is a direct call.

| Field | #115 destination | Role inferred from the linked code |
| --- | --- | --- |
| +64 | 0x64e0938 → 0x5cab560 | remove the final component |
| +84 | 0x64e09b0 → 0x5c8e8c0 | borrow the remaining path |
| +101 | 0x64dfca8 → 0x16815e0 | validate UTF-8 |
| +138 | 0x64e0928 → 0x1500a60 | test the selected directory |
| +172 | 0x64e0940 → 0x5c8f4c0 | recursive creation with mode 0777 |
| +198 | 0x1500b90 | convert a creation error |

At +73 the unsigned byte test accepts component tags 7 through 9
after subtracting seven. The other tags and a null path at +88
retain the input pair in r14 and rbx. At +105 the native bytes
`83 3c 24 01 74 0a` branch on a dword equal to one. The linked bytes
`80 3c 24 00 75 0a` branch on a nonzero byte. Both branches skip the
two loads at +111 and +116. This is a **byte mismatch** at +105, +108
and +109, with 183/210 raw and 183/186 outside six fields.

### Why the paths agree on validator outputs

[0x16815e0,0x16817d7) has one reachable return at +502. Its result
pointer moves to rax at +5. The success block stores the slice pair
at +455 and +459, zeros ecx at +463 and jumps to +494. The error
block stores the index and error information, then sets ecx to one
at +489. Both paths store the full rcx at +494. The checker walks
the direct CFG in each image and checks the incoming edges, register
writes and final store. It checks all 256 lead-byte widths at 0x46ebe7.
Both consumers select the parent for zero and the input for one.
For an injected two they disagree. Changing the error producer to
return two also fails the CFG check. No instruction is masked for
this discrepancy. This comparison establishes the branch decision
on the returned tags. It does not establish a concrete invalid UTF-8
parent reachable from a valid Rust string.

### Probe, creation and diagnostics

At 0x1500a60 the two metadata calls use slot 0x64e0930. The first
failure goes straight to the shared error drop at 0x150c590. Only
the second failure checks the word at 0x64f01d8 and can call Once
through 0x64df9f0. The initial word is 3 at offset 24 of the cell
0x64f01c0. The methods at +24 and +32 of 0x63fe250 are distinct
78-byte FDEs with identical normalized instructions. Success tests
the second mode word with mask 0xf000 against 0x4000.

The 3,615-byte recursive create path reuses both component operations
and the metadata slot. Its mkdir displacements at +1508, +2088 and
+3179 and the long-path callback at 0x5c81110 bind to the same import.
The comparison follows both allocating C-string paths, the NUL
diagnostic, stat64 and try_statx. At 0x5c9f780 +148 and +619 the
displacement precedes an immediate, so the RIP base is five bytes
past the field. Both checks select 0x64ec9a0, the same slot as
the calls at +180 and +642. State reads and stores bind to one BSS
byte at 0x6500088. The two syscall edges are import bindings only.
Three four-entry error switches, six component cases and 122 errno
entries resolve to the same instruction offsets in both images.

A nonzero creation result reaches the 115-byte closure at 0x1500b90.
Its format at 0x431532 is the compact encoding of
`ensure_dirs {dir}: {error}`. Both normal and exceptional exits call
the same 0x150c590 as the predicate. The comparison follows the
formatter at 0x150d950 through both message wrappers. Original type
names and historical codegen boundaries remain inferences.

## Independent build and controls

[build.py](build.py) compiles the repository's MIT record_writer.rs
in the existing locked scratch base. Exporting is_dir produces the
indirect call. Keeping addresses of the I/O error destructor and
anyhow format_err in that crate produces 291 and 115 bytes. The
export-only control gives 221 and 108. These roots are compiler
hypotheses. The earlier private build retains its 209-byte result.
The shared packet scripts recognize the two additional report builds
so the entire upstream check runs on each of these same executables.

[records.json](records.json) preserves the full directory bodies,
raw difference offsets, compiler fields, decoded destinations, CFI,
LSDA bytes and controls. Only four-byte PC32, PLT32 and GOTPCREL
fields in .rela.text are excluded. The checker independently decodes
operand ends and checks addends, slots, symbols and repeated edges.
Each displacement is perturbed by a low bit. The masked differences
stay unchanged while the destination test rejects the change.
The CFI comparison excludes the CIE personality displacement and
checks its referent against the drain for all eight LSDAs.

[offline.log](offline.log) lists target, source, length, raw equal,
equal outside fields, field count and unmasked differences. Of 24
aligned FDEs, 23 match outside fields, zero match raw and the caller
remains unequal. Count the pair 0x155fd80 and 0x1568980 once and
exclude 0x150c590, a twin of 0x14c4d00 and 0x4775060 in the earlier
graph. The remaining 21 helpers have 8,625/9,148 bytes equal raw
and 8,436/8,436 outside 178 fields. These are local comparisons,
not additional transport ownership. The previous 61 FDEs still
replay with their two CFI padding differences and split literal.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM
22.1.2, Python 3.12.3, Capstone 5.0.7 and GNU binutils 2.42.
The first two builds prepare the [drop prerequisites](../drop/README.md).
The independent Rust tests in the unified build are offline. No
captured artifact or comparison driver is executed. The directory
build uses the same ThinLTO, overflow checks, opt-level 3, codegen
units and --emit-relocs settings as drop.

~~~sh
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
p=research/work-items/RE-012-i3911-writer-drain
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x15020f0 --stop-address=0x15021c2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1500a60 --stop-address=0x1500c03 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x16815e0 --stop-address=0x16817d7 artifacts/node/115/hl-node
python3 -B "$p/lazy/build.py"
python3 -B "$p/unified/build.py"
python3 -B "$p/directory/build.py"
python3 -B "$p/directory/check.py" >work/directory-3911.log
diff -u "$p/directory/offline.log" work/directory-3911.log
(cd "$p/directory" && sha256sum -c MANIFEST.sha256)
~~~

## Remaining gaps

The tag test still differs. The argument initializer through 0x64f01c0
is 2,448 vs 2,364 bytes at 0x1568de0 and is excluded. Next compare
its argument collection and error cleanup to the Foundation build-mode
probe. The environment helper at 0x5c9a340 remains 519 vs 489.
Message construction beyond the wrappers, allocation and remaining
callees, runtime effects, ELF layout and full transport identity are
open. No registration or gate change.
