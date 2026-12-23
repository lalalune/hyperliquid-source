# RE-005 #3907 · Which integer names reach the writer on invalid markers?

Component serialization, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 026dedd7275ff060cde32f7289085d538f678060.

## Reproduce

Bash from repository root, Python 3.12.3, Capstone 5.0.7, Cargo and
rustc 1.95.0. Only local Rust builds execute. The shared interpreter
reads the target as data. All addresses are ELF VAs.

    mkdir -p work/i3907
    set -e
    p=research/work-items/RE-005-node115-serialization-behavior-emulation/marker-diagnostics
    for n in a b; do
     d=work/i3907/marker-$n
     cargo build --offline --locked --release --manifest-path src/bincode-fork/Cargo.toml --target-dir "$d"
     rustc --edition 2024 -C panic=abort -O -L dependency="$d/release/deps" --extern bincode_fork="$d/release/libbincode_fork.rlib" "$p/probe.rs" -o "$d/probe"
    done
    cmp work/i3907/marker-{a,b}/probe
    sha256sum work/i3907/marker-{a,b}/probe
    python3 -B "$p/replay.py" work/i3907/marker-{a,b}/probe >work/i3907/replay4
    cmp "$p/offline.log" work/i3907/replay4
    cargo test --offline --locked --manifest-path src/bincode-fork/Cargo.toml --target-dir work/i3907/test
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: The parent compares decoded tags and separately hooks
field formatting. Here the three observed error bytes feed 0x16087a0,
including both unhooked field paths. This handoff models a consumer,
without asserting a direct call from the decoder. The Rust probe takes
the actual DecoderImpl error to Debug. Only the terminal sink is hooked.

For markers fe and ff at length eight, 0x5821250 calls 0x58225c0
at 0x58212fa. Instructions 0x58226cf and 0x58226e7 set ESI to 3
(U64). At length nine, 0x5821308 and 0x5821320 instead set ESI to 2
(U32). Both paths dispatch through 0x64e7f78 to 0x5822700.
The found byte stays 4 (U128) or 12 (Reserved). The writer observes
the expected type switch. The usize path keeps 5 at both lengths.
Slow errors consume one marker, fast errors consume zero. Starting
at seven claimed bytes, exact budgets end at eleven or fifteen even
on failure. Unlimited single-byte inputs stay at seven.

The tag 3 arm at 0x1608aba supplies +1 directly and +2 by reference.
The two calls at 0x1608b11 and 0x1608b2f share 0x167d950. Table entries
0x6403200 and 0x6403220 select 0x1609a40 and 0x1609930 respectively.
Both index the length and pointer tables at 0x46aa30 and 0x6403308.

Runtime logs: [offline.log](offline.log) records input hashes and versions,
RELATIVE destinations, name bytes, raw triples, then matched traces.
Columns are kind, decimal marker, length (ab filler), pretty flag,
failure index (one-based or zero), consumed, claimed, return byte and
hex writes. FDE hashes, visited bytes, mutations and call edges follow.

## Implementation and comparison

Test results: 143 crate tests passed. Two locked release builds with
identical probe SHA-256
3347b91f1083e0452b32b245f739d875e205f4a74790c511f8ef0cae5ee107ba
each matched 567/567 traces over 21 inputs, including 483 rejected
writes and 42 one-past controls. Changing either field displacement
or either fast U32 immediate independently changed the diagnostic.
The latter two controls preserve cursor and charge.

Existing fp-serialization compiled artifacts compare raw equal over
10/10 exact FDEs (4,112 bytes, zero masks). The replay resolves 17
RIP-relative calls from those compiled bytes through target RELATIVE
slots to compared bodies, plus two field table entries and the shared
helper slot. This rechecks historical placements separately from the
new Rust behavior builds. No independent full ELF link is implied.

## Results and limitations

No new window registration or gate. The writer, decoder-to-Debug
handoff and inputs are synthetic. The field and indentation helpers
lack compiled comparisons here. Other error tags, caller selection
and general formatting flags remain open. Next trace tag 4 through
the nonzero integer diagnostic and test its distinct field layout.
