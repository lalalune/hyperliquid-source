# RE-002 #11364 · Vault BTree drop and its exception edge

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f039e41dcc9ceceea222b4d40230cb7bafc192f8. Static analysis only.

## Reproduce

From the root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0.
Use the saved visitor objects or regenerate with the first build.
Each harness supplies one build. Repeat the comparison offline.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
m=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc_b_l2
CARGO_TARGET_DIR=$PWD/work/i11364/peer RUSTFLAGS='-C save-temps --cap-lints allow -C linker=/usr/bin/true' cargo +1.95.0 build --manifest-path "$m/Cargo.toml" --locked --offline --release --target x86_64-unknown-linux-gnu
b=$p/l1map-vault-drop
python3 -B "$b/vault.py" >work/i11364/vault.replay
cmp "$b/vault.log" work/i11364/vault.replay
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence and comparison

- Change types: non-ui
- Proof of change: The bulk comparison already lists both drops as equal for harness 1430. This joins them to the two parent calls and explains the named Rust mismatch. Both object forms independently resolve the same panic data.
- Runtime logs: [Offline bytes and bindings](vault.log) include complete ELF VA bodies, header rows, CIE/FDE records and parsed LSDA bytes. Object rows give the saved section, offset and symbol.
- Test results: Repeated output agrees. Per body all 825 nonfield bit flips fail. Six field flips survive masking and change their resolved addresses. Short code and truncated LSDA fail.

The direct calls at 0x27824c4 and 0x5b24314 reach 0x247c0f0..0x247c441
and 0x524fc70..0x524ffc1 (exclusive). Header ranks 21057 and 102720
resolve the two FDEs. Both Rust objects agree on range, CFA, CIE with
personality and call sites. Offsets 0..832 have no landing pad.
The 13 bytes starting at 832 cover location setup and unwrap_failed.
Action zero transfers to UD2 at 847. Position-dependent frame pointers
are compared by referent via unwind_compare_115.

In each 849-byte body, exclude only six compiler disp32 fields at
51, 694, 785, 828, 835 and 841. The first four reference the same
sdallocx slot, including a tail jump. The last pair select distinct
location records at 0x642fba8 and 0x64a36e8 with identical path at
0x43a956 and line 600 column 48, then slot 0x64df830.
The VaultUserState specialization differs at 14 unmasked bytes.
At 67 and 500 the two MOVs independently write EAX and RDI and
preserve flags. No decoded direct jump enters either pair midway.
Their reversed order explains the entire residual. No scheduling mask
is applied. The layout representative agrees at all 825 positions.

## Limits

Type identity remains inferred. Allocator internals, asynchronous
observation between MOVs and whole sections remain open. No new text
registration or gate. Next follow the unwrap helper through panic_fmt.
