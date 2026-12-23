# RE-001 #18076 | Which long spellings can start a pending or repeated value?

Node-runtime and hl-node on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0db67f1e11065be0be1ad963a9d1887cf6d0d1a4. Static linked ELF VAs.

## Evidence

The parent compared already separated names. split.log now follows
both paths from the double-dash branch in FDE [0x1630c90,0x16352c2).
Assume ordinary long dispatch after the exact terminator check, a valid
token and a nonoverflowing counter. The first scan at 0x16318c5 selects
a loop at 0x16318e0 (no equals) or 0x16319f0 (equals present). Both
advance RDI through every initial dash. The all-dash path zeroes R15.
Without '=' the pointer at stack +0x40 is null. Otherwise 0x1631b16
finds the first '=' again, R15 becomes its relative index, +0x40 points
past it and +0x50 holds remaining length. Even an empty suffix has a
non-null pointer. At a value hit R9B receives the pointer-presence bit
and slot 0x64e1c58 resolves to 0x163a070.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, GNU readelf
2.42 and rustc 1.95.0 on Linux x86-64.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/long-split
    mkdir -p work/i18076
    python3 -B "$p/check.py" >work/i18076/split.log
    cmp "$p/split.log" work/i18076/split.log
    (cd "$p" && sha256sum -c manifest.sha256)

## Implementation and comparison

The replay rechecks scanner-settings and lookup, projects decoded byte
tests, and compiles both existing CLI split expressions together from
stdin with rustc --edition=2024 -C opt-level=0 and 3. Only the divergent
else blocks are replaced with unreachable!() for these double-dash inputs.
No captured execution, source edits, Cargo build dependency or masks.

## Results and limitations

Each build agreed between Rust expressions on 172/172 tokens. All 43
ordinary two-dash splits agree with #115. All 129 extra-dash names
differ, with 42 changes to captured value membership. For example,
---replica-cmds-style=actions reaches the captured name on this path
while Rust retains one dash. Every local key still misses the target.
All suffixes agree at this boundary. Changing either loop's projected
dash to plus changes 26 or 146 splits. No claim about full argv outcomes,
helper behavior, byte registration or gates. Next trace the suffix
through the resolved call before treating it as the stored value.
