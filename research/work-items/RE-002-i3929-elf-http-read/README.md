# RE-002 #3929 · Hyper client read and connection edges

RR04 ELF integration, Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 57c27c2e0e. Foundation allocation, vendored-crates dependency.
Static only. No first-party credit or gate change.

## Evidence

Which parser does poll_read_head call, and which fork Locations, callsites
and GOT slots survive in the compiled client? These six extents had no
registry overlap. The [client study](../RE-002-i3929-p01-hyper-fork-client/)
already identified ConnectingTcp::new and the
[message study](../RE-002-i3929-elf-message-roster/) distinguished the two
parser destinations. Here one build checks the caller and parser together,
the adjacent keep-alive path and both connection setup functions, including
the 3,229-byte connect with its four tracing branches.

| ELF VA | Inferred Hyper function | Bytes | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x172b2b0 | Conn::poll_read_head | 2989 | 2694 | 2689 |
| 0x172bf50 | Conn::poll_read_keep_alive | 2178 | 1862 | 1862 |
| 0x175c220 | Buffered::parse | 2478 | 2210 | 2210 |
| 0x2e2ade0 | Buffered::parse | 2478 | 2212 | 2210 |
| 0x2e7c100 | ConnectingTcp::new | 5385 | 5208 | 5193 |
| 0x2e7db50 | http::connect | 3229 | 2747 | 2741 |

Each range covers a complete FDE and a whole compiled function.
[records.json](records.json) preserves the exclusive ends, FDE addresses,
symbols, hashes, raw target fields, addends and destinations. The only
masks are 458 four-byte PC32, PLT32 and GOTPCREL fields from the objects.
No placement. Across 18,737 target bytes, 16,933 agree raw and all
16,905 outside fields agree. Both parser rows use the same section of
[bodies.bin](bodies.bin), giving 16,259 distinct source bytes. The checker
searches all same-length FDEs, verifies Capstone instruction boundaries
and compares CFA, CIE, personality, LSDA and type entries with
unwind_compare_115. All six frame comparisons return equal. Truncation,
a flipped opcode and changed displacement are controls.

The +222 field of 0x172b2b0 names the parser that calls a 969-byte
poll_read_from_io at +361. The competing 925-byte callee fails at both
0x175bc10 and 0x2e29a10. The two parsers use separate io.rs records
ending at 0x640f580 and 0x64520a8. Their lines 205, 221, 239 and 231
and full paths agree with the compiler. The 30 Location references across
the six functions reach 29 records, including two uses of 0x645a0f8.
Each path includes the object symbol offset and relocation addend.
A shifted path fails. File bytes and pointer positions of 18 callsites
and their metadata match, including the +64 back edges. For example,
connect accesses the interest bytes of 0x64f2d40, 0x64f2d58, 0x64f2d70
and 0x64f2d88 with PC32 addend 12 and the callsite bases with -4.
Its +289 field calls 0x5c68610, consistent with the
[socket2 analysis](../RE-002-node115-socket2-version-callers/).

## Limits

[offline.log](offline.log) records raw data, dynamic slots, LSDA sites,
rejected helpers and counts by operand. Of 243 direct or GOT function
references checked against FDEs, 150 reach matching object bodies outside
fields, 58 differ and 35 lack a unique available body. In particular
parse_headers is 1,707 versus 1,803 and 1,704 bytes. The +2436 drop of
0x175c220 is 113 versus 397. Helpers receive no new credit. The other
215 fields comprise 23 imports checked by dynamic name, 11 resume PLT
references, 52 tracing references, 30 Locations, 30 matching literal
references and 69 other or nonlocal data/code references. Metadata
string and trait targets beyond the cycle, dynamic library bindings,
specific generic types and integrated layout remain open. Next test
which client context reproduces both parse_headers bodies.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc/Cargo 1.95.0.
The MIT Hyper 0.14.16 crate uses the prior inferred fork patch. The
client harness lock SHA-256 is
`46f3a0b453e2e1c3cfffc28d50585cb8a8a05bae8252c4e56529fe02e68291c3`.
The build script gives the exact remaps, release ThinLTO with overflow
checks, saved objects and four jobs. Run from the repo root with cached
dependencies. Neither probe nor node runs. The two builds agreed.

~~~sh
set -eu
p=research/work-items/RE-002-i3929-elf-http-read
for d in i25A i25B; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/check.py" --check "work/$d" >"work/$d.read"
  cmp "$p/offline.log" "work/$d.read"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
~~~

Generation uses --record followed by --register via upsert_windows
in dep-vendored-crates-06. The checks rerun the comparisons and require
the exact evidence bytes and registry rows.
