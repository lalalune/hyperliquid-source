# RE-011 #3922 · Raw hex decoder result writes

Component evm-rpc. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Independent MIT Rust in
src/node115-raw-hex-decoder/src/result.rs, exported through lib.rs.
Unchanged lockfile. Before this change decode_hex only returned values.
decode_into also fills the caller's 24-byte buffer and keeps ownership with
the Rust result.

## Evidence

offline.log records the three complete readelf FDE ranges and hashes against
the parent functions.tsv and selected objdump instructions at ELF VAs.
Parent relocations.tsv binds the call at 0x16ef329 via 0x64e1e50 to
0x167afd0. The caller negates the first word and branches on overflow.
The odd path at 0x167b028 writes a dword one at +8 and the signed minimum
at +0, then jumps to the epilogue. Nothing writes +12 through +23.
On invalid digits the helper at 0x167a940 scans to the first ff table
entry and stores a dword zero, zero-extended character and qword index.
0x167b112 copies all 16 bytes at +8 and sets the same sentinel. The
post-prefix pointer advances at 0x167b000. On success 0x167b209 stores
half the adjusted length twice around the data pointer (one if empty).
Infer capacity, pointer, length from the allocation and caller comparison.

## Reproduce

Run at repository root with the tool versions in offline.log.

    d=research/work-items/RE-011-evm-raw-forward-115/decoder-result-writes
    python3 "$d/check.py" > work/i3922-slots.log
    cmp work/i3922-slots.log "$d/offline.log"
    cargo test --locked --offline --manifest-path src/node115-raw-hex-decoder/Cargo.toml --target-dir work/i3922/target

Only reconstructed code executes. Rust opt levels 0 and 3 each match
2321/2321 static projections drawn from the parent 17 fixtures and all
256 byte values at nine positions including SIMD boundaries and index 256.
The oracle uses the authenticated table at 0x46d50c and the stores above.
The probe checks nonempty addresses against the owned allocation before
redacting that word to zero. No other mask. Four crate tests passed.
Controls reject changed body hashes, a cleared odd tail and an unadjusted
index. No native execution, OOM/unwind behavior, byte identity, integrated
RPC or gate claim. Next trace the adapter's tagged ownership words.
