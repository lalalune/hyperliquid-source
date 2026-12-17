# RE-008 · Consensus validator startup cleanup · #3926

Can Rust account for the cleanup at ELF VA `0x24ae640` on both consensus
server initialization paths? Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `ee38fbde8d`. New source is in this packet and pinned in
`records.json`. Scope is this packet, its test in `tests/`, the consensus
shard and its generated coverage. No gate change.

## Observations

The server FDEs at `0x2af0660` and `0x2cbbbe0` both reference
`node/src/consensus/server.rs` line 83 column 40. They call `0x2505040`
at `0x2af0d1a` and `0x2cbc31f` respectively. Each supplies its own
29-byte `node_startup_validator_config` literal and a Location for
`node/src/startup.rs` line 98 column 41. The shared callee passes
`rsp+0x100` at `0x2505588` to the cleanup call at `0x2505590`.
This supports allocation to the consensus server path. Startup code also
participates. Exclusive ownership and the private source name are unknown.

The full FDE `[0x24ae640,0x24ae683)` was unregistered. It tests two
capacities at +8 and +32 independently. For nonzero capacity it loads the
following pointer and calls sized deallocation with flags zero. The first
size is the capacity in bytes, the second is capacity shifted left by two.
A nonnull word at +112 selects a tail jump via the first slot of its first
pointer. Otherwise the function returns.

The control at `[0x2ddea00,0x2ddea29)` instead has a byte buffer at +0
and optional dispatch at +64. It is called by `0x2dff5c0` on a cleanup
edge from the state path at `0x2e1b6b0`. It already has registration
`node115-xcopy-2ddea00`. It receives no additional credit.

## Inference and comparison

`main.rs` uses independent Rust layout probes with Vec<u8>, Vec<u32> and
Option<anyhow::Error>. The vendored anyhow 1.0.104 supplies a thin pointer
with the observed dispatch shape. These types model destruction only. Even
the distinction between String and a byte vector remains open. The opaque
words stand for gaps between observed fields. The final type size, runtime
vtable entries, full caller semantics and wider unwind paths remain unknown.

| FDE | Raw equal | Equal outside relocations | GOTPCREL offsets | New windows |
| --- | ---: | ---: | --- | ---: |
| 0x24ae640 | 59/67 | 59/59 | 21, 46 | 1 |
| 0x2ddea00 | 37/41 | 37/37 | 20 | 0 |

The archive concatenates unchanged Rust symbol bytes in table order. Each
four-byte field comes from a linked R_X86_64_GOTPCREL with addend -4.
The target lacks static text relocations. In both images the verifier
requires the FF 15 RIP-relative call, decodes its displacement and checks
the GOT slot and unique R_X86_64_RELATIVE binding. The compiled destination
is the function symbol `_rjem_sdallocx`. For #115 the slot `0x64df4a0`
resolves to `0x635de30`, identified by the existing RE-002 jemalloc
source-link record `node115-native-w3-tls-0320`. No allocator bytes are
credited. The matching CIE and unwind program exclude only the FDE's
independently decoded CIE and initial-PC references. Neither leaf has LSDA.

## Reproduce

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33
and rustc 1.95.0 (59807616e), run

```sh
p=research/work-items/RE-008-node115-consensus-low-status-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" --rebuild
python3 -m unittest discover -s tests -p 'test_consensus_low_status_cleanup_115.py' -v
CARGO_HOME=$(mktemp -d) CARGO_TARGET_DIR=$(mktemp -d) cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
```

The two fresh locked builds use ThinLTO, 16 codegen units, optimization
level 3, checked overflow, tikv-jemallocator 0.6.0 and --emit-relocs.
They produced identical ELFs. The static check rejects a one-bit change
in each byte on either side, including each displacement. Tests also
reject a wrong relocation kind, addend, symbol, dynamic destination or
unwind program. The Rust tests cover all eight buffer and dispatch cases
in the probe. See `offline.log` for raw results with checkout paths
abbreviated. No captured program ran. Next, trace the +112 store to
identify the optional object's concrete dispatch table.
