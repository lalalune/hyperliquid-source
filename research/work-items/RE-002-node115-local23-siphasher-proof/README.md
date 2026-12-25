# RE-002 #3929 · SipHasher attribution at two node #115 map lookups

Component `vendored-crates`, local23-siphasher. Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assigned Git revision `88a671d84d3e582265b3e927cf21a454937fe55e`.
The shared checkout reached `2dcdda41af4ee4f4c55ef76c163a98081b025f36`
during testing. Git diff showed unchanged node, siphasher and phf_shared
inputs. Changes are confined to this packet.

## Finding

Can these fixed-width SipHash calls establish a dependency on siphasher?
The standard library RandomState probe reproduces all 1,197 distinct
bytes of two hash functions and their shared writer after resolving two
direct calls. The vendored 64-bit probe misses 158 bytes in each function
and 98 in its writer. This separates two plausible providers under the
tested compilation conditions. The observed code requires no external
siphasher dependency to reproduce.

## Consumer evidence

All addresses are ELF VAs. The startFeeTrial wrapper in
`tools/re010_fee_trial_115.py` and the catalogue entry
`node115-i11389-cloidmap-4716730` provided leads. Prior work also identifies
0x4717440 as SipHash. The comparison here tests the competing source
implementations through both call relocations and the writer. It reads
the target directly without catalogue difference lists.

* At 0x2385530 the caller copies 16+4 bytes from RDX. For a map at
  RCX+0x3ca0 the multi-entry path loads two words at map+0x38 and +0x40
  into RDI and RSI, leaving RDX as the key pointer. The call at 0x2385598
  reaches 0x4717440. Its RAX result goes to RSI for 0x3ed25b0 alongside
  the copied key in RDX. That probe shifts the hash by 57 for a tag and
  masks the low bits for indexing. At 0x3ed2631 it scales an entry index
  by 3 then 16 and compares 16+4 bytes at entry+8 and +24. Success
  returns EAX=1 and reaches the caller's 0xea word store at 0x23855b9.
  The singleton comparison independently uses those offsets and reaches
  the same store on equality.
* At 0x4716730 the singleton comparison reads 16 bytes. The larger-map
  path uses the same two map offsets, moves the saved query pointer to
  RDX and calls 0x47175b0 at 0x4716787. RAX again feeds RSI, this time
  for 0x3ee6620. The two hash bodies pass 20 and 16 respectively in EDX
  to 0x45927a0. The second downstream probe remains outside this comparison.

## Source and comparison

Under `src/node115-db/vendor`, `siphasher-1.0.4/Cargo.toml` identifies
the independent MIT OR Apache-2.0 input. Its `src/sip.rs` and
`src/sip128.rs` implement distinct SipHasher13 output variants.
`phf_shared-0.13.1/src/lib.rs` uses the latter with (0, key), writes string
bytes and splits both finish128 words. The 128-bit probes here vary both
inputs to hold the input ABI comparable. Both emit 152-byte wrappers with
a separate finish128_with_state call and the distinctive initial v1
constant ending in 0x83. Both fail the 363-byte extent test. No claim
about a compiled PHF parser follows. Neither the vendor directory nor
candidate versions 1.0.1 through 1.0.3 establish target ownership.

The independently authored probe uses an out-of-line slice writer with
two fixed lengths per type, based on the observed sibling calls. This
choice matters. An exploratory unconstrained slice entry produced a
one-byte standard writer discrepancy at +35 (cmp r11,4 versus target
cmp r8,4). The final probe exposes only the observed widths. It makes
no claim about the original optimization inputs or other lengths.

The verifier checks the whole artifact and six PC-relative .eh_frame
records against CIE 0xca6ed8, then decodes selected instructions with
Capstone in x86-64 mode. For each 64-bit wrapper it follows the object's
single R_X86_64_PLT32 reference to the compiler-emitted feed section,
checks its bytes independently and places the call using S+A-P with
S=0x45927a0, A=-4 and P=wrapper+117. There are no masks. The raw log
includes body hashes, compiler section hashes and all differing byte
offsets for equal-length comparisons. The sources hash covers concatenated
binary SHA-256 digests in build() order. Each standard placement rejects
a one-bit displacement change. Replacing the placement address with its
sibling and recalculating the relocation leaves exactly one wrong byte
at +109, the length immediate.

## Evidence

Tested offline on macOS arm64 with Python 3.12.14, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The verifier
invokes rustc directly for x86_64-unknown-linux-gnu at opt-level 3,
building the 2018 library with std and a 2021 probe object under work/.
No linking or target execution. From the repository root with work/ present:

```sh
p=research/work-items/RE-002-node115-local23-siphasher-proof
python3 -B research/work-items/RE-002-node115-local23-siphasher-proof/verify.py >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

Two runs agreed. The exact match supports standard-library compatibility
at these call sites. Other versions, flags or independent implementations
could converge. A unique dependency claim still needs separate crate-specific
evidence such as a source location linked to a surviving consumer.
No whole-node build, version identification or progress gate is claimed.
