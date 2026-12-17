# RE-002 #3929 · jsonrpsee-core batch response boundary on #115

Linux x86-64 node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Initial build base 9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512. Replay base edeceb922d94bc10eb052b6140adf0cb7c84fe3a. New probe and verifier are MIT.

## Observed in the ELF

The vendor inventory's three files and build provenance's eight occurrences from
0x430ada replay exactly. Neither record gives a version. No literal
`z_forks/jsonrpsee-core/` was found. The seed catalogue has no address seeds.
The verifier reads the signed PC-relative start and range from four actual
.eh_frame records selected via work/index/node-115-fde.tsv, decodes each entire
extent and checks internal direct branch destinations against instruction starts.
This does not recover indirect jump tables or establish reachability of every block.

* Within the 8,611-byte FDE at 0x2e3cb60, call 0x2e3e8bb resolves through
  R_X86_64_RELATIVE slot 0x64e88f8 to 0x2f1cec0. The caller passes rsp+0x50
  as result storage and tests its leading dword against 2. Inequality jumps to
  0x2e3ead1. The equality path includes a loop back to 0x2e3e6de.
  A separate unsigned >=2 branch on [rbx+0x3f0] leads to the finish call
  0x2e3e9e7 through 0x64e8908 to 0x2f1d2b0.
* The 995-byte callee checks both carries in builder length + response length + 1
  (ADD/JB then INC/JE), converging at 0x2f1d1ce with method_response.rs
  Location 346:19. Before the unsigned inclusive limit test it calls 0x2e55800
  via 0x64e8990 with builder+32 and the response field at +40.
  The within-limit path writes a comma and result tag 2. The other path loads
  -32011, the 32-byte batch error message and the limit formatting prefix.
* Finish references Locations 389:62 and 373:59. The existing
  RE-002-node115-rust-vendor-wave5-census finish comparison repeats with
  599/679 raw equal, zero differences outside 24 four-byte object relocations.
  The mask covers only the relocation offsets recorded in the rebuilt text
  section (PC32, PLT32 or GOT-relative forms). Referent identity remains open.

## Source comparison and limits

The existing RE-002-i3929-jsonrpsee-itoa-census harness lock selects MIT
jsonrpsee-core 0.26.1, checksum
ba6e425d1828eb60a9e054f77b60e375fbf46aabff72c46b5ea24406566f7e91.
The downloaded crate's .cargo_vcs_info.json reports core at
bcc84901f3c882f4233f293e5acf018643cbd412. Its src/server/method_response.rs
343–355 predicts the checked lengths, extension merge before rejection,
strict excess rejection and comma. Together these support identifying
0x2f1cec0 as BatchResponseBuilder::append and the helper as an extension
merge candidate. The caller's private source and helper identity remain unknown.

With rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, jemalloc, http 1.6.0
and itoa 1.0.11, the public probe rejects 36 and accepts 37 and 38 bytes.
The rebuilt append is **1,116 bytes (+121)** with 34 relocations. In place of
the target's pre-limit helper call the object tests both extension pointers
locally before the limit load at +0x78. This is consistent with different
inlining. It cannot distinguish build settings from vendored changes.
No append normalization or new registerable window. Target lock, features,
local patches and full relocation closure remain unresolved. The earlier
2,494 vs 2,500 MethodResponse::response gap is separate and remains open.

## Evidence

Run from the repository root with Python, Capstone 5.0.7, pyelftools 0.32,
binutils and the locked Cargo cache. To populate a missing cache use
`cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path research/work-items/RE-002-i3929-jsonrpsee-itoa-census/harness/Cargo.toml`.
Use a fresh work/jbuild directory for the probe. Only the public-source probe
runs. The corrupt control changes the actual JBE opcode to JB in memory,
preserving the displacement and bypassing the digest check for that test.

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-jsonrpsee-core-proof
make doctor
make verify
python3 "$P/verify.py"
bash "$P/replay.sh" >work/jreplay.log
diff -u "$P/offline.log" work/jreplay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

offline.log retains stdout from replay.sh including the locked Rust probe,
object comparisons and static checks. Cargo progress goes to stderr.
