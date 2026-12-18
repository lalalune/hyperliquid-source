# RE-008 #3928 · Staking JSON reader and epoch fallback

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of the enclosing reader left open by the
[validator set build](../RE-001-node115-staking-validator-set-json/).
Register one vendored-crates dependency under staking.
The [foundation result](../RE-001-foundation-epoch-default/) at
0x1f31850 landed during the experiment. The verifier compares our
second symbol directly with its saved object bytes and excludes
that callee from registration.

## Observations

The #115 FDE at 0x10c351c covers [0x1ea22a0, 0x1ea4404).
E8 instructions at 0x1d71a85 and 0x1d81b2b in FDEs starting
0x1d71a40 and 0x1d7f620 reach its entry. The description at
0x6420148 points to "struct Staking with 6 elements". The six
field names start at 0x5d229e and end with allowed_validators at
0x5d22e4. The Expected method at 0x2774050 via 0x6424ff0+24
references "struct Staking". The 14 signed offsets at 0x5d083c
agree with the compiled jump table. Both 0x1ea3609 and 0x1ea3be1
load 3153600000. This supports the model's hundred-year default
for epoch_duration_seconds.

Calls at 0x1ea2a71 and 0x1ea3658 resolve to the same EpochState
reader [0x1f31850, 0x1f3273c). Its loads at 0x1f321b2 and
0x1f321fb agree with the Unix epoch fallback for start_time.
The harness uses a simplified date parser. This comparison does
not establish complete timestamp semantics.

## Compilation and controls

The build uses the independent state model with the EpochState
field default, json and vote-tracker features and a remapped
serde_json path. With import limit 70 and ThinLTO import evolution
factor 0.7 the readers are 8411 and 3495 bytes. Changing the
factor to 0.5 for the final crate gives the following two clean
build results. The setting is a reproduction parameter. The
production flags are unknown.

| Reader | Raw equal | Four-byte fields | Equal outside fields | CFI and LSDA |
|---|---:|---:|---:|---|
| Staking | 7952/8548 | 161 | 7904/7904 | agree, LSDA 0x1d71d8 |
| EpochState (context) | 3506/3820 | 85 | 3480/3480 | agree, LSDA 0x1dd268 |

Only object PC-relative relocation fields are masked. Each
corresponds to a decoded call or RIP-relative operand. Re-encoding
the observed targets reproduces the bodies. This depends on known
placement. Each body matches just its own entry among equal-length
FDEs. The checks include one-byte boundary shifts, truncation,
omitting each field, a non-field mutation and a bit flip at every
placed byte. A field mutation passes masking and fails placement.
The census retains both negative bodies, operand destinations,
data, helper comparisons, CFI and exception tables.

Of 32 object-backed Staking helper destinations, 23 agree outside
fields. The remaining nine are 0x1d75420, 0x1e28ea0, 0x246fa80,
0x2d7d830, 0x2477530, 0x2473280, 0x24aa0d0, 0x24b6a50 and
0x24fd960. The read.rs descriptor at 0x64229e8 has matching path
and column but line 597 in this build versus 570 in #115. The
two de.rs locations agree. Shared Expected method 0x5c4f180,
allocator and unwind linkage, transitive calls, full data layout
and whole-ELF identity remain open.

## Reproduce

Run from the repository root on Linux x86-64 with Rust 1.95.0,
LLVM 22.1.2, Python 3.12, Capstone 5.0.7 and pyelftools 0.33.
Use fresh output names. The dummy linker leaves compiler objects.
The captured executable is read only.

~~~sh
p=research/work-items/RE-008-staking-epoch-json
bash "$p/build.sh" ep28c
bash "$p/build.sh" ep28d
bash "$p/build.sh" ep28ctrl 0.7
python3 -B "$p/verify.py" work/json5/ep28{c,d,ctrl} >work/epoch28.log
cmp "$p/offline.log" work/epoch28.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1ea22a0 --stop-address=0x1ea4404 artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate census.json and bodies.bin.
Run `python3 -B "$p/register.py"` then `make catalogue` for registration.
