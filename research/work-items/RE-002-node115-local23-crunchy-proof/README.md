# RE-002 #3929 · crunchy at the node #115 finalize loop

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `2730dc4115d00be2e87b87d8072dd0ff08347a48`.
Foundation, vendored-crates. Files are README.md, verify.py, offline.log
and MANIFEST.sha256.

## A register call beyond the four direct GOT calls

The prior [consumer scan](../RE-002-node115-local23-keccak-proof/README.md)
identified two RIP-relative calls each from update and finalize. The new
edge is **0x5cdaed9 → 0x5cda380** in finalize's repeated output path.
The disassembly in offline.log starts after the earlier call at 0x5cdae79.
Addresses are unrebased ELF VAs.

* R12 receives R14 minus R15 (remaining output after the first chunk).
  R13 loads the full rate at RSP+216. Unsigned below at 0x5cdae90
  skips the loop. Otherwise RBP takes RSP+8 and RBX loads the pointer
  through 0x64ecb70 at 0x5cdae97. Its dynamic RELATIVE addend is 0x5cda380.
* After bounds checks, 0x5cdaed0 calls memcpy through GLOB_DAT 0x64df508
  with destination [RSP]+R15, source RBP and length R13. Under SysV AMD64,
  RBX and RBP survive memcpy. The next MOV passes RBP in RDI and FF D3
  calls RBX. R15 advances and R12 decreases by R13. The rate reload
  and unsigned JAE at 0x5cdaeec return to 0x5cdaea0, retaining both
  registers across iterations.
* This implements the subsequent full blocks of tiny-keccak's
  KeccakState::squeeze (src/lib.rs lines 435–457). At zero initial
  offset and positive rate the register call requires at least two
  rates of output. A 32-byte output at rate 136 cannot establish runtime
  use of this edge. No runtime reachability is assumed.

## Source and frame placement

Under `src/node115-l1-block-number-precompile/vendor/`, tiny-keccak-2.0.2
(CC0-1.0) declares crunchy "0.2.2", a compatible version requirement.
The independent tree supplies crunchy-0.2.4 (MIT). Its build.rs emits
constant-index arms for 5 and splits 24 into two 12s, covering the
unroll! sites in keccak_function! used by src/keccakf.rs. The outer
round loop remains ordinary Rust. The verifier checks vendor Rust and
manifest file hashes and runs only the host macro generator, then emits
Linux rlib/object files with rustc 1.95.0 (59807616e), keccak enabled,
-O and overflow checks on for the consumer. The default limit_128 and
explicit limit_64 generate distinct macro files but identical checked
machine code and frames. Neither the limit nor the original node's
crunchy version or Cargo ownership can be recovered from these matches.
No 0.2.2 source build is claimed.

Both builds independently match the 192-byte table at 0x94c518 and
1,410 bytes of keccakf after PC32 placement at +0x473. The 111 bytes
[0x5cdae7f,0x5cdaeee) match after placing finalize GOTPCREL fields
+0x15a (keccakf) and +0x192 (memcpy). Each displacement is destination
minus four minus field VA. No masks. Both whole target body hashes are
checked against the catalogue. Only the stated caller slice is rebuilt
and compared here.

The object frame relocations select the same two text sections. The
24-byte CIE matches at 0xca6ed8. Recompute the backward CIE pointer
and signed PC-relative initial location for each FDE. Finalize includes
four extra zero bytes counted in its target record length. All 76 and
84 bytes match respectively at 0xfe5558 and 0xfe55f0. The decoded rules
place CFA at RSP+152 after the permutation prologue and RSP+288 at the
finalize return PC 0x5cdaedb. Each saves its incoming RBX at CFA−56.
Thus the permutation saves the loop's function pointer while finalize
saves its own caller's RBX. These are static unwind rules only.
No additional coverage or completion credit.

## Offline replay

Tested with Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 and the
installed x86_64-unknown-linux-gnu Rust target. From the repository root
with work/ present run

```sh
p=research/work-items/RE-002-node115-local23-crunchy-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Two runs agreed byte for byte. In-memory bit flips independently rejected
the RBX save offset (0xfe5618, both builds), slot displacement (0x5cdae9a),
call register (0x5cdaeda) and backedge (0x5cdaeed). No node execution.
