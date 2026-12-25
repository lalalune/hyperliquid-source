# RE-001 #3906 Foundation — standard header name lookup

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 094b568c5bef2108e9023ec4404817bcd19fcde1 had no standard name lookup
in src/node115-three-digit-decimal/lib.rs. The new standard_name_id
recovers the byte-to-tag relation. The catalogue attributes the body to
http StandardHeader::from_bytes across multiple versions. Version unresolved.

## Reproduce

From repository root on Linux x86-64, tool versions in raw.txt, unchanged lockfile.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in standard-name ordinary-value pseudo-dispatch method-transfer; do
        bash "$d/$s/replay.sh" >"work/$s.log" && diff -u "$d/$s/raw.txt" "work/$s.log" || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

Linked VAs. raw.txt records the FDE, complete body hash, caller and entry
bytes, seven signed relative tables and all accepted spellings in tag order.
At 0x2e543f2 the call through 0x64e8978 resolves to 0x2e51860..0x2e542f0.
Unsigned length minus two above 33 goes to 0x2e51909 returning 81.
Otherwise the table at 0x6193dc selects by length. Six nested tables
select by adjusted byte. trace.py partitions independent byte domains
on each reachable branch, including failures. Every non-81 return
requires a singleton domain at every position. All 2296 decoded
instructions visited across paths. Text offsets are VA minus 4096,
rodata offsets equal VA. Static analysis only.

## Implementation and comparison

Independent Rust slice match against the extracted dictionary. 291781/291781
checks passed including all substitutions, strict prefixes, appended zero
and long inputs. Wrong accept ID and uppercase TE controls failed as expected.
Three earlier replays matched, four crate tests passed. No captured execution,
two-build comparison, normalization, new compiled registration or gate claim.
Next connect the translated scratch bytes and long-name path at 0x2e54310.
