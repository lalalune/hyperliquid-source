# RE-008 #3926 · Where is the socket address in an incoming TCP stream record?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 09da9a0b60. Addresses are ELF VAs, ends exclusive. One new
serde_json dependency window under foundation. No gate requested.

## Caller and layout evidence

The [clocked writers](../RE-008-node115-clocked-consensus-records/README.md)
established an 80-byte transfer. The provisional `Left` tuple there had the
socket before the digest. The row establishes the opposite serialization
order. Both layouts fit the transfer. The following operands distinguish them.

* The producer loads `Incoming tcp stream` at 0x5a777ae, sets the slice
  length to 19 and passes rsp+0x170 to 0x4e3eed0 at 0x5a777dc.
* The writer transfers five consecutive 16-byte chunks to rsp+0x98 through
  rsp+0xd8. It passes the timestamped row at rsp+0x88 to 0x50e5ae0 at
  0x4e3f05d. The row reads the label at +16 and +24. At 0x50e5c3c it
  selects +32 for the call through 0x64e4d08 → 0x2eabb50, supplying 32
  source bytes and 66 bytes of output capacity. The key's meaning is open.
* At 0x50e5cd3 it advances R15 by 64, moves the result to RSI and calls
  0x51148e0 at 0x50e5cdf. This is offset 48 in the original 80 bytes.
  The next instruction tests the compound state byte in memory. The
  out-of-line element has no observable success return at this site.
* In the element, the word at RSI equals one on the IPv6 path. That
  path selects +4 and a 58-byte buffer. The other path uses +2 and 21
  bytes for IPv4. Each formats a bounded string, escapes its contents
  through 0x50a3510 and writes both quotes. This is a Rust layout inference
  for valid discriminants. No behavior for invalid Rust values is assumed.

## Rebuild and limits

[socket.rs](socket.rs) adapts the MIT [clocked probe](../RE-001-node115-consensus-error-fields/README.md)
and its existing locked tuple-writer workspace. There are two users of
SocketAddr. The second is a compilation control. Only the first models
the selected record. The probe requests inlining of the three socket
Serialize implementations on the copied serde_core 1.0.229 sources,
preserving source line positions. It keeps put out of line. Rust 1.95.0
with ThinLTO, one node codegen unit, release optimization, overflow checks
and jemalloc emits the same element in two independent build directories.
The parent puts measure 1,178 and 1,035 bytes. Neither closes the 1,243-byte
node row. Dropping the second use eliminates the distinct 684-byte element
and gives a 2,185-byte put. These choices do not establish the original
compiler flags or the exact application types.

The complete .text FDE 0x51148e0..0x5114b8c and Rust STT_FUNC agree at
587/684 raw bytes and 584/584 outside 25 four-byte PC32, PLT32 or GOTPCREL
fields. No other bytes are masked. [census.py](census.py) checks the
decoded sites, symbol roles and zero placeholders, then applies each
signed endpoint minus field VA minus four. All 684 placed bytes agree.
It rejects each single low-bit flip, one-byte truncation and extension,
all 25 endpoint increments, a formatter swap and a panic-location swap.
The zR CIE and CFI agree apart from FDE placement, record links and trailing
zero padding. There is no LSDA for this FDE.

Both nine-byte Display adapters have identical input bytes. Separate
relocations bind 0x50d8d00 to the IPv6 slot 0x64e11c0 and 0x50d8ce0 to
the IPv4 slot 0x64e11c8. The Buf table at 0x64a0cc0 has size 24, alignment
eight and three methods. The error table at 0x64a19b0 has one method.
All four slot bodies at 0x5c4f330, 0x50ed010, 0x50ed200 and 0x4fcd370
and the escape body also place completely. These seven comparisons
total 908 bytes with no additional credit. The source location suffixes
and line and column numbers agree including serde_core lines 897 and
878. Build path prefixes and lengths differ. Remaining gaps include the
underlying std display implementations, fmt::write, panic endpoints and
vector growth (127 bytes here versus 142 at 0x5963a10). The earlier
[escape table comparison](../RE-008-node115-clocked-consensus-records/README.md)
checks the shared data. No whole-ELF equivalence claim.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU sed and locked offline
Cargo inputs. Build products stay in work/. Neither the probe nor any
captured executable is run.

```sh
p=research/work-items/RE-008-node115-stream-socket-element
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/socket.rs"
bash "$p/build.sh" >work/socket-replay.log
cmp "$p/offline.log" work/socket-replay.log
```

[bodies.bin](bodies.bin) is unplaced compiler output. [census.json](census.json)
contains the complete FDE coordinates, hashes, raw mismatches and
relocations. [offline.log](offline.log) retains caller bytes, raw target
operands, linkage, table, CFI and negative build evidence. The comparison
uses the MIT listener certificate verifier. Next, can the key and label
serialization be inlined while keeping the socket element shared so that
0x50e5ae0 also matches?
