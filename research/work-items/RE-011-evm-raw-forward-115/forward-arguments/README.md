# RE-011 #3922 Forwarded argument admission

Component evm-rpc, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fe390aacfcd30a454d53879cd1c4e7b260567de2. Independent MIT Rust
in src/evm-rpc/src/handlers.rs and tests/forward_params.rs, existing lock.

## Evidence

offline.log records linked ELF VAs, FDE bounds and hashes, instruction
bytes and selected edges. See parent functions.tsv, control-flow.tsv,
hex-cases.tsv and relocations.tsv for the string path and poll slot.
The object comparison at 0x1707a7c uses five bytes. Mismatches go to
0x16ff3c0, repeats branch to 0x1707f23, missing to 0x1707d42.
The two arguments converge at 0x1702c60. The positional caller consumes
one result. 0x16b4004 copies the accepted buffer without checking length.
0x1748797 calls the encoder which reserves twice the length plus two
and stores 0x7830 even for empty input. Infer empty bytes can be sent.

New numeric trace from 0x170582a through 0x1700040 to 0x16ffcf0
distinguishes unsigned tag 1 and signed tag 2 from floating tag 0.
The minus branch clears edx. Negating zero at 0x16ffd69 leaves SF clear,
so -0 misses the tag 2 path at 0x16ffe58 and returns tag 0 via 0x16fffb5.
Exponent and decimal syntax divert before integer classification.
Both accepted tags require an unsigned payload below 256. The Rust
handler uses the JSON number lexeme to avoid rounding or coercion.

## Reproduce

Run at repository root on Linux x86-64. Python, Capstone, Rust versions,
Cargo and rustc arguments and digests are in offline.log. For before.json
run the same packet with --before on the base tree and retain its last line.

    p=research/work-items/RE-011-evm-raw-forward-115/forward-arguments
    python3 -B $p/check.py > /tmp/args.log
    cmp /tmp/args.log $p/offline.log
    cargo test --locked --offline --manifest-path src/evm-rpc/Cargo.toml
    cargo test --locked --offline --release --manifest-path src/evm-rpc/Cargo.toml

## Implementation and comparison

The probe checks admission, raw bytes and code against static branch
inferences at the HTTP handler with no reply queued. 778 mismatches
before, zero after across 1603 requests. Mutating the expected exclusive
limit to 255 detects both forms. Integration tests check queued reply
preservation. No node execution, network, byte matching, masks or gate.
Error detail serialization, arbitrary JSON syntax, helper closure and
live transport remain open. Next trace missing positional argument data.
