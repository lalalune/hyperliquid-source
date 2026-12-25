# RE-001 #3906 — Which Rayon bridge handles the ranked key batches?

Foundation utilities on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference revision 42a390a82656a82bc7110466946550cee021f7f2.
Changes confined to this packet. The producer-result probe previously
stopped at an external list producer. This probe builds the parallel
filter with the actual vendored Rayon 1.10.0 implementation.

## Evidence

Addresses are ELF VAs. See records.json for the complete FDE bytes,
ELF symbol bytes, relocations, placements and dynamic bindings.
The call at 0x457c7b3 reaches 0x457d950. The producer's +151 PLT32
field names the same bridge symbol measured here at 0x3ebd810..0x3ebda3a.
The helper compares half the length against the minimum. On the serial
path it constructs a folder containing a vector and a capture pointer,
computes the end at base plus count times eight, consumes at 0x3913ec0
and completes at 0x35c3940. The latter returns an empty list for
zero length or allocates one 40-byte node for the batch. The split
path calls in_worker at 0x3b92090 and joins lists. The out-of-range
path references “mid > len” and the location at 0x648f4f8. Its relocated
file name ends in rayon/src/vec.rs and line 221 column 35 lands on
split_at_mut in the vendored source. No source path identity claim.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, GNU readelf 2.42 and Cargo/rustc 1.95.0, run

    p=research/work-items/RE-001-i3906-btree-key-collector/ranked-bridge
    python3 "$p/replay.py" | diff -u "$p/offline.log" -
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Use --emit to regenerate records.json and bridge.hex. The temporary
Cargo project combines the sibling ranked-insertion source through
the ranked ordering definitions with filter.rs. profile.toml and
deps.lock are its manifest and lock. All dependencies resolve offline
to the repository's vendored paths under their existing licenses.
The probe is MIT. Only local Rust tests execute. Synthetic lookup and
rank fixtures check separate rejection stages, duplicate elimination,
capture passing and sorted collection over 0 through 4096 inputs
at one and three workers. They do not reproduce application scoring.

## Implementation and comparison

Two clean release builds with ThinLTO agree. The checked range includes
three complete dependency functions. Each field uses S-4-P with S
the observed direct destination, slot or data VA. No other masks.
The replay checks the cross-symbol edges and rejects a wrong folder
call and one low-bit flip per byte after placement.

## Results and limitations

Zero raw-equal, three relocation-qualified, zero unmatched in this
three-function comparison. Producer 254/298 raw, bridge 518/554,
completion 216/243. Only the bridge is proposed for new registration
in proposal.json under vendored-crates. The other two have existing
registrations. No additional first-party or gate credit. Full helper,
data, exception and ELF identity remain open. The five capture types
are layout hypotheses. Next compare the two-stage filter at 0x3913ec0,
especially the vector growth call. The outer collector remains open.
