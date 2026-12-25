# RE-007 #3916 · price retention on Linux x86-64 #115

Tested parent 7f21f18d2f99514a8d8d5c84635931ecb883bada plus this packet and the new unwind test in src/node115-price-list-retain/tests/retain.rs. Static input artifacts/node/115/hl-node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Boat's automatic fast-forward failed on missing Git object 4a0ae78878776c0e0cba2945bd3fdebedb1eb787. Compared trees against origin/main 668936e31c520e6c4940a0b963c5bbdc6ecee29a. Both crates and the RE-006 build input were unchanged. Both catalogue snapshots had 948/990 and 776/834 raw bytes. No direct PR or gate edit.

## Coordinator candidate

Upgrade existing node115-re006-obfde-366ce20 in orderbook, shared with risk. At fixed FDE placement [0x366ce20,0x366d1fe) the linked caller is 990/990 exact with no masks, recovering 42 differing bytes in 48 field bytes. No new text extent. The corresponding exception table at 0x2b9c10 matches 36 bytes including three padding bytes (33 encoded). Target FDE 0x11ee338 supplies the LSDA pointer directly. The index locates records and pyelftools decodes the actual .eh_frame entries. No claim on matching CFI bytes.

## Evidence and limits

* Rebuild the independent RE-006-node115-orderbook-fde-rebuild/lib_jem.rs sweep module using build.sh. Read the saved post-ThinLTO ELF object. offline.log contains raw section hex, RELA offsets/types/symbols/addends, raw differences, generated linker script, linked hex and Capstone xrefs. ELF types 2, 4 and 9 are PC32, PLT32 and GOTPCREL. Only the baseline and peer checks allow four bytes per RELA. The caller has six PLT32 references to the same Rust predicate, three GOTPCREL memmoves and three PLT32 resumes.
* The predicate's longest relocation-free run (+173, 220 bytes) occurs once in .text. Subtraction gives 0x3d987f0, checked against FDE 0x12682f4 and all 774 non-field bytes. Its 58 differences across 60 relocation bytes remain open. The GOT address comes from memmove GLOB_DAT and the resume stub from the JUMP_SLOT ordinal plus the .plt header, verified by decoding its jump. No target caller operand feeds placement. LLD discards unrelated bodies and resolves the Rust peer and resume symbols to those external positions. It allocates a single GOT slot at the observed memmove slot address. Unresolved imports are allowed for this static link. Slot contents, the PLT body, allocator shim and opaque callees are outside the identity claim. Neither linked image is run. An exploratory whole-object GNU ld link failed on unrelated hidden symbols.
* The first three predicate calls precede compaction. Only the later three have cleanup pads in the decoded call-site table. In phase order the pads at 0x366d1c3, 0x366d188 and 0x366d14d call memmove, store r14 at descriptor offsets 16, 40 and 64 respectively, then resume unwinding. This supports the Vec retain guard interpretation in RE-007-node115-price-list-retain. The first verifier accepted an extension of the first protected range by one byte. It now checks instruction boundaries and exact call ends. Independent corrupt LSDA copies extend and truncate that range and shift its pad into an instruction.
* The functional crate's lib.rs uses std ring/tree lookups and node115-open-interest-cap::project, its sole path dependency. Existing retain.rs tests cover lookup, cap reload, typed stops and rendering. The new test injects a host overflow diagnostic panic after rejection and a surviving row in each phase. It checks the panic payload, prior messages by count, committed earlier lists, restored failing row and suffix, and untouched later lists. This tests the guard interpretation independently of the RE-006 codegen model. It does not establish that a native diagnostic panics, or prove full helper semantics, native allocation behavior or whole-node identity.

## Offline replay from root

Use rustc +1.95.0 on x86_64-unknown-linux-gnu, Capstone 5.0.7 and pyelftools 0.32. Initial make doctor and make verify passed (15081 manifests, 117806 entries before this packet).

```sh
set -e
p=research/work-items/RE-007-node115-part-risk-22-proof
mkdir -p work/r22
python3 "$p/verify.py" >work/r22/replay
cmp "$p/offline.log" work/r22/replay
cargo +1.95.0 test -j2 --offline --locked --manifest-path src/node115-price-list-retain/Cargo.toml --target-dir work/r22/test -- --test-threads=1 >work/r22/tests 2>&1
grep '^test ' work/r22/tests | diff - "$p/tests.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
