# RE-011 #3922 · Named bytes visitor for eth_sendRawTransaction

Component evm-rpc, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 34876bfa58 with the unplaced comparison routines in
RE-011-i3922-using-big-blocks. New code is MIT. This closes one reader
comparison. Component identity remains open.

## Reproduce

Run from the repository root on Linux x86-64. I used rustc 1.95.0
(59807616e, LLVM 22.1.2), GNU c++filt 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use two unused output directories.

```sh
set -e
p=research/work-items/RE-011-i3922-send-raw-visitor
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/clean7b work/clean7c; do bash "$p/build.sh" "$d"; done
python3 -B "$p/verify.py" work/clean7b work/clean7c >work/visitor7.log
cmp "$p/offline.log" work/visitor7.log
objdump -d -Mintel --start-address=0x1707920 --stop-address=0x17080d5 artifacts/node/115/hl-node
```

The build uses the RE-002 Alloy serde manifest and the jem_abi allocator
call shim. Two vendored path substitutions select bytes 1.11.1 and
serde_json 1.0.152. The script checks the adjusted lock digest before
building offline with serde 1.0.229 and alloy-primitives 1.7.3. Cargo
builds the library dependencies. Rustc compiles visitor.rs with 16
codegen units, overflow checks and ThinLTO, preserving unplaced objects.
The linker is disabled. No captured binary or comparison program runs.
Use --write on the verification command to regenerate visitor.bin and
records.json. The separate --register option uses the repository shard
helper and checks for overlaps before adding the visitor.

## Evidence

All addresses are ELF VAs. The poll starting at 0x16b3dd0 calls
0x16ffb20 at 0x16b3f57. At 0x16ffb6c the latter calls 0x1707920.
The compiler wrapper's PLT32 field at +77 identifies the derived
visitor. FDE 0x1078550 covers [0x1707920, 0x17080d5). Its CIE,
CFA instructions, personality, exception types, filters and 22
call-site rows at LSDA 0x1975a8 agree with the compiled object.

* Both the map path at 0x1707b1f and sequence path at 0x1707be0 call
  0x1702c60. The compiler references resolve to the same 1,835-byte
  Bytes seed. The unknown-key path at 0x1707a9b calls the 1,598-byte
  IgnoredAny specialization 0x16ff3c0.
* Missing and duplicate field paths reference "bytes" at 0x47e5b2
  and separate format records at 0x4325c4 and 0x43351a. The length
  diagnostic at 0x640bf58 names "struct ParamsObject with 1 element".
  The two Expected vtables at 0x640bf08 and 0x640c180 resolve to
  0x5c4f180 and 0x174c790. The latter compiler body also loads
  "struct ParamsObject". All six overflow location references agree
  without a line adjustment.
* The earlier RE-011-i3922-send-raw-params packet established the
  wrapper but left the visitor at 3,797 or 1,939 bytes. This experiment
  adds an independent second owner of std::io::Error to the context
  record via a skipped field. Removing only that field produces the
  1,939-byte body with 49 relocations twice. With it, both builds call
  the io::Error destructor at 0x1704360 through fields +912 and +1374.
  The context record is a compiler probe. Only ParamsObject with its
  single Bytes field models the request. No claim about the original
  source layout or compiler flags follows from the match.

## Comparison and limits

One first-party derived request visitor, following the allocation of the
server-macro ParamsObject readers. Of 1,973 bytes, 1,777 agree raw and
1,773/1,773 agree outside 50 four-byte PC32, PLT32 and GOTPCREL fields.
Zero raw-identical windows and one relocation-qualified window here.
The raw object, target digest, full offset lists, addends, destinations,
constants and LSDA rows are in visitor.bin and records.json. Both builds
give identical records. Redirecting each reference separately, including
a valid alternative function at +512, passes the masked comparison but
fails binding. A changed opcode, missing field, short body and shortened
FDE are also rejected.

Of 16 supporting bodies, 13 agree outside relocations with matching
frames (5,841 raw bytes of 6,231). Display at 0x16c7ba0 and fix_position
at 0x173ed60 agree outside relocations but have different CFA programs.
peek_error at 0x16ffc80 spans 102 bytes against 207 compiled. No
supporting window gets additional credit. The raw log columns give VA,
compiler and target sizes, raw equality, field count, frame differences,
compiler hash and symbol. A dash skips alignment for unequal extents.
External GOT and unwind destinations are checked as bindings only.
Nested helper relocations, indirect Bytes release calls through slot
+32, full data layout and ELF placement remain open. Next isolate the
out-of-line position and syntax-error calls at 0x16ffca6 and 0x16ffcb8.
