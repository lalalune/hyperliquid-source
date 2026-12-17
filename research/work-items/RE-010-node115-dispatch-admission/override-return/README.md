# RE-010 #3924 Override return into TWAP cancel and isolated margin

Action-dispatch, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 88cdff1b8f2b834962b8da396b77f87b20f63873.
Static ELF VAs and synthetic Rust. No captured executable runs.

## Reproduce at repository root

~~~sh
q=research/work-items/RE-010-node115-dispatch-admission/override-return
sha256sum -c "$q/inputs.sha256"
python3 -B "$q/replay.py"
cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test override_lookup --test override_admission --test selection_cleanup --test freeze_handoff --test handler_admission -- --nocapture --test-threads=1
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Python 3, Capstone 5. Rust log retains nonempty stdout lines. Two
independent rustc 1.95.0 edition 2021 -O -Coverflow-checks=yes lib
objects produced identical bodies and relocation records. No linker.
compiler.hex concatenates unmodified emitted bodies in comparison.json
order with offsets in decoded bytes.

## From lookup result to admission

The earlier ../native.rs layout probe produced 728 bytes for the
741-byte FDE at 0x2a8ab70. The new test projection keeps the 0xb8
account, +0xa0 target, 0xd0 ring stride and +0xa18 map. It snapshots
the input via Cell and owns each search key. Cell models the entry
copy and makes no claim about the original Rust type. The first
hit supplies both the fallback and the second search key.

The new 742-byte resolver is still unmatched. The extent difference
of one hides stack and instruction selection differences including
a 0x88 versus 0x68 stack reservation. No aligned score or masking.
The target's +0x5b field names imported memcmp slot 0x64dfb50.
Both object and target call that loaded register twice and reference
the ring helper twice. Target +0x117 and +0x263 resolve to 0x24cd450.
The 477-byte helper matches 457 raw bytes and all 457 outside five
four-byte GOTPCREL fields, each targeting that same import. This is
an existing rust-alloc comparison. No duplicate credit. The imported
implementation and final placement remain open.

Both resolver bodies write the 4-byte tail at +17, 16-byte head at
+1 and tag at +0. The two raw caller spans show tag 1 bypassing
owner lookup to 0x2c0a735 and 0x2c13f7c. The other edges start at
0x2c0a654 and 0x2c13eb1. See ../calls.tsv for the enclosing FDEs,
alias calls and prior-key differences. Seventeen single-bit controls
cover call fields, payload offsets, a helper instruction and bypasses.

The Rust integration test reuses the 1,126 stored target-derived
lookup traces from RE-010-node115-override-lookups. It compares
the physical layout projection directly, then passes each logical
map through Admission::handle with a competing singleton alias.
412 misses use the owner and 714 hits bypass it. Restricting the
effective key rejects arm 37 with 0x120. Arm 35 instead reaches
0x16e and then forwards both addresses when thawed. These 3,378
caller outcomes compose observed branches with synthetic state.
They are not runtime traces. Tree allocation shape, arbitrary
aliases and downstream mutations are outside scope. No gate.
Next isolate the second key's stack lifetime and fallback reload.
