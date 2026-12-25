# RE-001 #18076 | Do registered run values split before storage?

Node-runtime and delivery CLI, Linux x86-64 #115 ELF VAs, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 06732bd33b2c416124affae2b4f0244edd1b411b.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, GNU readelf 2.42.
From repository root, static only, including the prior attached-value replay.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/value-layout
    mkdir -p work/i18076
    python3 -B "$p/check.py" >work/i18076/layout.log
    cmp work/i18076/layout.log "$p/layout.log"
    (cd "$p" && sha256sum -c manifest.sha256)

## Evidence

layout.log records the selected instructions and relocation resolutions.
The old trace stopped at 0x162fc50. Both constructor prefixes at stack
+0x60 and +0x2b0 reach +0x500 then +0x5f8 via two 0xf8 memcpy calls.
The clearinghouse copy covers 0x1d0. Style uses two 0xd0 copies, the
second starting at relative +0xe0. Its internal name replaces the gap.

On the long named, non-positional branch (+0xf8 zero) the 0x20 test
selects 0x1638ec9. Registration copies 0x210 and calls 0x166b550.
The first byte is zero, disabling the conditional count rewrite.
The 0xf8 prefix goes into the result at 0x166b66a **before** the
source resets at 0x166b6c5 and 0x166b6d0. The separate +0x108 block
moves to +0xf8. Thus flags move from +0x1b0 to +0x1a0. The append
uses +0x148 and stride 0x1e8, matching scanner 0x1631ba6.

## Implementation and comparison

check.py tracks only selected known immediate bytes across the observed
copies. It leaves padding and other writes unknown. For both options
the +0xf0 dword equals the comparison at 0x162fca8. The settings
shortcut at 0x162fc9e reaches the same tail transfer. At 0x1636270,
assuming the index increment succeeds, +0xe0 zero bypasses bcmp and
passes the same pointer and length to slot 0x64e1c88 with internal
name +0x170/+0x178. This extends the attached versus separate '='
difference through the first storage call. Neither commas nor empty
values trigger splitting here.

## Results and limitations

2/2 declaration paths agree. Truncating the prefix to 0xf3 loses a
required byte. Substituting comma selects the split path when settings
permit, and a non-null terminator enables a length check. Assumes
successful helpers, normal memcpy semantics and no intervening record
mutation. No target execution, new Rust, normalization, byte registration
or gate. Local-only options still have no target declarations. Next
resolve whether successful insertion requests another pending token.
