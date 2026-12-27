# RE-012 #3927 — outcome cache lock unwind ownership

Node-runtime, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `3a2ab957b183a2955a8848616ff36a956d078d9c`.
Static semantic result only. No window or gate change.

## Evidence

`original.log` quotes the unmatched result from
`RE-012-i3927-node-runtime-dec24-wave19/README.md`
(SHA-256 29cf60e2d479d7d8acee977d1f8ff135e80c7bdc7d24087eae3c7baf9a58c539). That
1,380-byte attempt remains 33 bytes long. Its candidate bytes were not
in that packet. The new comparison measures cleanup events only.

Observed ELF VAs in `comparison.log`. FDE at file offset 0x111cf20
covers [0x25034f0,0x2503a33), 1,347 bytes (text file offset VA minus
0x1000). CIE zPLR and signed PC-relative augmentation lead to LSDA
0x2243ec. Its 15 rows include 11 calls with nonzero pad and action zero.
The log records all rows, selected input instructions and every instruction
from the first landing pad through the FDE end.

* 0x250381b and 0x2503878 both call 0x47721f0 via slot 0x64e5c00.
  The first unwinds via 0x250399f to 0x25039b8, setting BPL to 1.
  The second enters 0x250398b, calls 0x24a9f30 on rsp+0x3c0,
  and clears EBP. Both clean rsp+0xc8 and conditionally free the
  name. At 0x25039e6 the instruction test bpl,bpl feeds sete bl at 0x25039e9. Only the second
  skips the rsp+0xa8 and rsp+0x88 calls after release.
* The initial name failure at 0x2503539 instead enters 0x25039ee,
  retaining RSI in R13 and clearing EBX. The other pads reload R13
  from rsp+0x48. All converge on one locked decrement at 0x25039f3.
  Only zero calls through 0x64e5f88 with the address of that stack slot.
  R_X86_64_RELATIVE resolves this to 0x2ee4040. Its 473-byte hash
  matches catalogue entry node115-container-drops-2ee4040.
  On success, the pair at rsp+0x40 (zero and RSI) goes to output+0x6a8.
* Action 1 ranges cover the cleanup calls including the slow path,
  targeting 0x2503a2d. The model stops at resume and assumes cleanup returns.

Inference using wave 19 field names and the catalogue's layout stand-ins:
the counted value is consistent with Arc and the second factory call
has taken both original limits. The first call takes clones. The two
extra limit cleanup calls therefore depend on construction stage,
independently of whether the strong count reached zero. Exact value type,
helper internals, nested unwind behavior and the spill mismatch remain open.
Next test a by-value Arc constructor against these landing pads.

## Offline replay

From repository root with the packet installed, GNU objcopy on PATH,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.14 and Capstone 5.0.7.
Tested on arm64 macOS with binutils 2.47.20260726. Only reads the node.
Use a fresh temporary directory for outputs.

```sh
p=research/work-items/RE-012-i3927-115-25034f0
t=$(mktemp -d)
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
for i in 1 2; do
  rustup run 1.95.0 rustc --edition=2024 --crate-type=lib --target x86_64-unknown-linux-gnu --emit=obj "$p/model.rs" -o "$t/$i.o"
  objcopy -O binary -j .traces "$t/$i.o" "$t/$i.bin"
done
cmp "$t/1.bin" "$t/2.bin"
python3 -I "$p/replay.py" . "$t/1.bin" > "$t/result"
cmp "$p/comparison.log" "$t/result"
```

The Rust model emits 396 bytes of constant event rows. The independent
static walk follows decoded branches and resolves direct and relative-slot
calls. Columns vary nonempty name and last reference in order 00,01,10,11.
44/44 structural cases agree. Some combinations may be unreachable.
No operand masking, executable comparison, full relocation closure,
vtable or whole-node claim. LSDA byte 7 XOR 1 lands inside an instruction.
Byte 48 XOR 0x34 redirects write to the valid read pad. Both are rejected.
