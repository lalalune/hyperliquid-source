# RE-001 #18076 | Does a stored run value leave the scanner pending?

Node-runtime and delivery CLI. Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b9fe4e7e4336e87300b363807792cb24d4060c97. Linked ELF VAs.

## Reproduce

Repository root, Python 3.12.3, Capstone 5.0.7, readelf 2.42.
Static reads only. The check replays value-layout and its prerequisites.

    p=research/work-items/RE-012-node115-cli-common-settings/i18076-local-run/after-value
    mkdir -p work/i18076
    python3 -B "$p/check.py" >work/i18076/after.log
    cmp work/i18076/after.log "$p/after.log"
    (cd "$p" && sha256sum -c manifest.sha256)

## Evidence

after.log includes complete FDE disassembly for insertion 0x1666cc0 and
the predicate 0x16671a0. The prior packet stopped at slot 0x64e1c88.
On the nonzero entry-result arm a new 72-byte bucket receives a name
at -72/-64, capacity one at -32 and zero at -16. The zero result
reuses an existing bucket end from stack +8. Both reach the length
test. Nonempty input copies RBX bytes from R14 via memcpy. Zero length
sets R15 to one. Both test capacity and write at data + 24 * old count
before incrementing -16. Thus an existing value survives another append,
including an empty append, assuming successful reserve and valid storage.
This agrees with the sibling run-values validator stride.

0x1636314 records the index and 0x1636332 precedes a possible additional
name loop. On normal continuation, 0x16363cb checks the internal name.
The predicate compares length and bytes at the same bucket offsets.
On equality, +0x20, +0x30 and +0x40 are zero for both options from
the constructor copies in value-layout. The +0x20 conditional rewrite
is disabled. The final mask 2 on +0x1a0 is clear in 0x424, so AL is
zero independently of value count. This gives tag 6 at result +8
and the high-bit sentinel at +0. The separate-value caller reloads
R15 from stack +0x78 and takes the success edge via 0x1631860.
Tag 1 instead identifies a pending option at 0x16316a0.

## Implementation and comparison

Rustc and Cargo 1.95.0. The command below failed because Cargo needed
a lockfile update. No lock was edited.

    cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test pending_run_values --test local_run_option_values --target-dir work/i18076/build -j 3

The fallback compiled the current cli.rs directly with cached debug
dependencies from earlier hl-node builds. The initial standalone link
omitted chrono and net_utils and failed E0433. tests.sh supplies both.
It requires the same cache identified in tests.log and re-exports the
selected runtime for the pending test. No captured code runs.

    bash "$p/tests.sh"

## Results and limitations

Six focused Rust tests passed with that cache. No clean Cargo build
claim. make doctor and make verify passed in the batch started before
the preceding pull. make catalogue-check reported stale
research/catalogue/byte-coverage.json. A first static span ended inside
the instruction following 0x16310ee, corrected to exclusive 0x16310f3.

2/2 hit projections return 6. Miss, mask flip and minimum-presence
controls yield 1. Exact and maximum controls divert before the mask.
Eight append projections exercise empty, nonempty and growth paths.
No proof of hash-table invariants across helpers, final target diagnostic,
local-option registration, compiled Rust identity, masks or gate credit.
Next check entry lookup 0x16688e0 and whether index insertion preserves
the same name and value bucket across repeats.
