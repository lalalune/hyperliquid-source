# RE-001 #3914 · One-word ABI conversion at 0x38d3310

Component l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline ea08a19031 and the [linked decoder packet](../RE-001-abi-frames-38d3880/).
The [earlier object work](../RE-010-node115-l1-shared-abi-decode/) left
this instance and 0x38d3490 open.

## Evidence

ELF VAs, end exclusive. In the caller [0x4345480,0x434ab9a), 0x434687d
loads the 17 bytes `utils::abi_decode` from 0x7caaef and 0x4346898 calls
[0x38d3310,0x38d348c). The callee saves the output, input pointer and
length from RDI, RSI and RDX. It ignores the string argument. The source
path l1/src/utils.rs follows the earlier sibling attribution. No original
Rust symbol is available.

At 0x38d3334, lengths below 32 branch to 0x38d33d7, which writes a
zero tag before calling the error drop. Length 32 takes the data path.
The code reads bytes 0 through 31 and has no further length test.
Four bswap instructions at 0x38d3386–0x38d3393 reverse the 64-bit limbs.
The low limb comes from bytes 24 through 31, the high limb from 0 through
7. Output offsets 8, 16, 24 and 32 receive the limbs and offset 0 gets
tag 1. The panic handler at 0x38d340e runs the same global and TLS
counter sequence as the sibling decoders. Its normal return writes zero.

## Reconstruction and comparison

The independent Rust probe in build.sh retains a function pointer to
the guarded Alloy Uint<256> decoder. The choice of an unsigned result
models the bits. Signedness, nominal wrapper, source-level signature,
and the distinction between validation modes for unrestricted words
are unresolved. No additional window is claimed for alternative forms.

Three codegen units yield a 380-byte STT_FUNC at 0x56940 and matching
full FDE extents. Two units yield 470 bytes. Two clean three-unit links
produce identical .text and comparison records. 338/380 bytes are raw
equal and 328/328 agree outside 13 checked four-byte operands. The
six PLT32, five GOTPCREL and two TPOFF32 fields come from .rela.text.
The first three calls all reach 0x38f9750. The remaining ten roles
follow the existing uint64 decoder bindings, with the reconstructed
cache at 0x1560a40. The linked symbol, base and addend, decoded
destinations, caller bytes and both frame records are in census.json.
bodies.bin is the unmodified linked function.

The CIE and CFA programs agree after resolving pointers and ignoring
trailing zero CFA padding. All 48 LSDA bytes agree. The protected
intervals at offsets 26, 298 and 355 land at offsets 254, 352 and 374.
The first catches a decoder panic, the second drops the payload during
unwinding and the last reaches panic_in_cleanup. Each link rejects
491 controls covering all 328 unmasked byte positions, 26 redirects,
13 omitted fields, 120 unwind byte changes and four incorrect extents.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7, pyelftools 0.33 and rustc 1.95.0 (59807616e). Use the predecessor's
locked harness and cached dependencies. The probe uses opt-level 3,
overflow checks and ThinLTO. No compared binary executes.

```sh
D=research/work-items/RE-001-abi-word-38d3310
P=research/work-items/RE-001-abi-frames-38d3880
(cd "$D" && sha256sum -c MANIFEST.sha256)
W=$(mktemp -d work/abi-word.XXXXXXXX)
bash "$P/build.sh" "$W/base"
bash "$D/build.sh" "$W/base" "$W/word"
python3 -B "$D/census.py" "$W/word" >"$W/replay"
cmp "$D/offline.log" "$W/replay"
objdump -d -Mintel --start-address=0x38d3310 --stop-address=0x38d348c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x434687d --stop-address=0x434689d artifacts/node/115/hl-node
readelf -Wr "$W/word/a/probe3"
```

Regeneration uses --write on census.py, then `python3 -B "$D/register.py"`
and `make catalogue` with the packet staged.

## Limits

Four helpers agree outside their own relocation fields. The error drop
is 191 bytes here against 213 on node #115, panic_message is a 452-byte
stand-in against 541 and sdallocx is 152 against 165. These checks give
no additional helper credit. Their transitive calls, vtables, data and
whole-component identity remain open. Next investigate the outlined
dynamic-string decoder called by the adjacent 0x38d3490 instance.
