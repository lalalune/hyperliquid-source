# RE-004 #3908 relative price call and constant resolution

Component `assets`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base and parent MIT harness revision `5c03735e278e53d954361ab5686127631f058399`.
The parent compared code after masking relocation fields. Do the eight
data operands and two calls per FDE lead where that model expects?

## Reproduce

From repository root with work/ present, run
`python3 -B research/work-items/RE-004-i3908-spot-meta-and-px-diff/relative-operands/replay.py`.
Versions appear in offline.log. Replay builds the parent's locked workspace twice
in separate temporary directories with RUSTFLAGS="-C save-temps" and
`cargo build --release --offline --locked --target x86_64-unknown-linux-gnu`
(ThinLTO, opt 3, overflow checks enabled). GNU objdump -h/-t/-r reads the
post-LTO ELF object. No captured execution or network.

## Evidence

Change types: non-ui
Test results: offline.log records both builds, complete .eh_frame VA extents,
body hashes, instruction bytes and symbol resolutions. The script joins
each object relocation to the decoded instruction ending four bytes after
the field begins. Capstone 5.0.7 reports disp_size 2 for some SSE forms,
so check disp_offset against instruction length and independently read
the signed little-endian dword against the decoded displacement.
Proof of change: previously 40 masked fields in four registered callers.
The two rebuilt bodies still compare after masking only the ten four-byte
ELF relocations each. All 32 PC32 reads now compare at full operand width
against compiled constant pool bytes, including the repeated 2^64 and
distinct predecessor used for unsigned saturation. These reads alias
seven target constants. All four GOTPCREL round calls use slot 0x64e1890.
Its R_X86_64_RELATIVE addend selects the raw-equal compiler-builtins
window 0x63efe40..0x63efeb1, refining the parent's PLT description.
Runtime logs: offline.log includes the four PLT32 direct destinations.
Each caller rejects a changed opcode byte, constant displacement, GOT
displacement, direct displacement, wrong slot addend and changed object literal.

## Limits

The inferred perp pair 0x2891e00 and 0x5a00e70 reaches 0x2891f50
and 0x5a01110. Spot 0x2891cb0 and 0x5a00fc0 reaches 0x2892150
and 0x5a01310. The harness models only their call boundary. The lookup
bodies and layouts remain outside this comparison. No new window, vtable,
whole-ELF or gate claim. Next integrate divisor selection into Rust metadata.
