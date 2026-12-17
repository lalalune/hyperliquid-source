# RE-011 #3922 — First and subsequent JSON object entries

Linux x86-64 evm-rpc node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 99abee8f9daec5bc9bd55fb23da3778468cb3313. Independent MIT Rust under the existing locked crate.

## Reproduce

Repository root, Python 3.12, Capstone 5.0.7, GNU binutils 2.42, rustc 1.95.0. Static ELF reads and local Rust probes only.

```sh
s=src/node115-evm-rpc-field-identifier-expecting
d=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/data-map
python3 "$d/replay.py" >work/object.out && cmp work/object.out "$d/offline.log"
cargo test --offline --locked --manifest-path "$s/Cargo.toml"
python3 -m unittest discover -s tests -p test_evm_rpc_field_identifier_expecting_identity_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: data-value injected every map result. data_map.rs now reaches the raw parser boundary through the error body or a nested array and handles ordinary maps recursively.

At ELF VA 0x16fd3dc the caller supplies a 64-byte pair iterator to 0x16b5100..0x16b56e3. First-key helper 0x16fe4e0 and raw text helper 0x16fe690 dispatch through 0x47dec4 and 0x47ded4. Both reject byte forms. Two overlapping SIMD comparisons cover 30 bytes at 0x47c3e0. The matching branch selects the high-bit sentinel and invokes 0x1700d90 via 0x16b5205 after text conversion. A parser rejection returns through 0x1742270. Only success reaches the remaining-count check at 0x16fd42a and potential length error and drop.

Later pairs at 0x16fccd0 call the message converter at 0x16fe790 before the recursive data call. This accepts UTF-8 bytes, including the reserved name as an ordinary key. Both insertions reach 0x172d810. Equal length and zero comparison at 0x172db2f..0x172db61 lead to the old 72-byte value being returned and the new value stored in the same entry at +24. The loop drops replaced values at 0x16b54ce.

Runtime logs: offline.log includes FDE hashes, raw instructions for the visitor and key helpers, focused caller and insertion ranges, literal and table bytes, input and output digests and JSON metrics. tests.log contains Cargo results.

Test results: 18 Rust and three Python tests passed. Repeated replay matched. Both builds agreed with the static projection on 219841 cases each. First-value retention changed 5724 outcomes.

## Implementation and comparison

The oracle checks call destinations, dispatch tables and literal comparisons and manually models their branches. The probe passes a sequence error with map data. Each seven-byte fixture gives a count and up to three key/value indices padded with zeros. All products through length three over ten key and six value choices plus 30 single-bit marker mutations with six values each are covered. Output includes raw callback count, failure or success category and ordered object keys and values. Parser fixtures return true, false or rejection. The nested Rust test also uses the map form of the outer error.

## Results and limitations

Object symbols span 2773 and 1901 bytes against 1507. Neither matches, no masks or placement requested. The projection uses linear key search and integrates the parent length check. Hashing, actual parser behavior, allocator, ABI, error construction and unwind remain open. No gate requested. Next reconstruct the end-of-input and whitespace checks following 0x1700ddd in 0x1700d90.

Repository checks at the base above passed make verify. make catalogue-check failed on the shared root README.md with the following output. The root file has no local diff and the packet adds no catalogue record or top-level work item. Shared regeneration remains with the controller.

```
python3 tools/catalogue.py --check
Stale catalogue: README.md; run make catalogue
make: *** [Makefile:32: catalogue-check] Error 1
```
