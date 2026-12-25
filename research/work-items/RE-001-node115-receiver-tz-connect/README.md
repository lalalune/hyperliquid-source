# RE-001 #3929 · Route formatting, receiver, time zone and connection destructors

Foundation dependency windows for Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 6ff92b49b2. S3 rows with empty attribution, FDE indices 568, 4592, 4755 and 6810.
Static comparison only. No captured executable or probe is run.

## Observations

All ranges are ELF virtual addresses with exclusive ends. [census.json](census.json)
contains the raw target bodies, source symbols, offsets, operand sites and references.
The checker replays twelve prior comparisons using their registered bytes and masks.

* 0x1466380–0x146639a. The caller at 0x14664c0 references the 33-byte
  Axum nesting suffix at 0x45ba6d, loads 0x1466330 and 0x1466380 at
  0x146676d and 0x1466783, and uses template c0 c0 00 at 0x433517.
  The format_inner slot 0x64df6e8 resolves to 0x141e3a0. The second
  formatter adds 16 to the string data pointer and jumps through
  0x64df720 to Formatter::pad at 0x167fa70 (GOTPCREL offset 22).
  The probe uses &Arc<str> as the second argument. Its join function
  references the matching core Display method at relocation +110.
  Arc is inferred from shared string layout and the surrounding Axum
  code. Rc would also have a two-word header. No caller match claimed.
* 0x161b4b0–0x161b4ce. Calls at 0x1617fa7 and 0x1619255 in the two MultiPoint
  methods at 0x1616e90 and 0x1618070. After advancing the argument by eight,
  the zero, nonzero tag with low 32 bits other than one, and low 32 bits equal to one paths jump to
  0x1619880, 0x1619700 and 0x1619790 respectively. All three targets were
  compared as std mpmc counter Receiver::release. PLT32 offsets 12, 21, 26.
* 0x162afe0–0x162afef. Table 0x6405938 has this destructor, size 24,
  alignment 8 and Debug 0x162bc50 for chrono's local tz_info::Error.
  The compiled table has the same layout and two absolute relocations.
  Only tag 6 loads the word at +8 and forwards to io::Error destruction
  at 0x162af10. PLT32 offset 10.
* 0x16f4ef0–0x16f4f0b. TcpSocket::connect's closure at 0x16f5e80
  calls here at 0x16f6234. State byte +44 selects either closing fd +40
  (state 0, GOTPCREL offset 23 to GLOB_DAT close at 0x64dfe78), dropping
  TcpStream (state 3, PLT32 offset 13 to 0x16f3e80), or returning.

## Inference and limits

The channel probe emits identical std mpmc Receiver::drop and core
drop_in_place of mpsc::Receiver<usize>, including identical relocation
symbols. Count the FDE once under rust-std for the shared Drop implementation.
Its original symbol and payload type remain uncertain. The Chrono and Tokio functions are
rust-core drop_in_place monomorphizations for Chrono and Tokio. Versions
0.4.38 and 1.53.1 are probe inputs. The Tokio probe needs reduced inlining
in this build. The default threshold gave a 120-byte connect_mio drop,
and Chrono without jemalloc gave a 147-byte error drop. Neither is counted.
These choices do not establish production settings.

[Offline comparison](offline.log) shows 70/98 raw bytes and 70/70 outside
seven four-byte compiler relocations with addend -4. Each one-bit mutation
at each stable byte fails. Mutations at each operand byte pass masking but
miss the checked destination. Destinations come from the target. The
harness is not linked at target addresses. CIE and CFA agree except that
the route and receiver objects each have eight DW_CFA_nop bytes against four. No LSDA.
A one-byte FDE range increase fails. The new builds need not reproduce
helper bodies, and data and caller bytes get no additional credit.
No gate change. Next check which codegen partition also reproduces
the three release bodies in the channel probe.

0x161b4b0 has since been registered as node115-blst-mpsc-receiver-drop-161b4b0.
0x16f4ef0 is node115-i3922-tokio-connect-mio-drop-16f4ef0. 0x1466380 is left to
another worker who had claimed it. All three stay here as compared controls without
credit. This packet registers 0x162afe0 only, 15 bytes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone, two repository-locked
harnesses with cached crates. Run from the root.

    p=research/work-items/RE-001-node115-receiver-tz-connect
    m=research/work-items/RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    w=$(mktemp -d work/receiver-tz-connect.XXXXXXXX)
    for i in a b; do
      CARGO_TARGET_DIR="$PWD/$w/h2$i" RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j4 --offline --locked --release --manifest-path "$m"
      bash "$p/build.sh" "$w/$i" "$w/h2$i"
    done
    python3 -B "$p/census.py" "$w/a" "$w/b" >"$w/replay"
    diff -u "$p/offline.log" "$w/replay"
    python3 -B "$p/register.py"
    python3 -B tools/byte_window_overlaps.py
    make verify catalogue-check

For initial capture use --write on census.py, then --register on register.py and make catalogue.
