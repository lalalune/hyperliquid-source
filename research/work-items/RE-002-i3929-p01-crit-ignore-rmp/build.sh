set -eu
: build.sh DIR [plain]: copy the RE-008 misc harness to DIR, add the tracker newtypes unless plain, build --features alerts
d="$1"; R="$PWD"
rm -rf "$d"; mkdir -p "$d"
cp -r research/work-items/RE-008-alt-state-type-decoders/harness/misc "$d/misc"
for f in "$d"/misc/Cargo.toml "$d"/misc/*/Cargo.toml; do sed -i -E "s#(\.\./)+src/#$R/src/#g; s#(\.\./)+research/#$R/research/#g" "$f"; done
if [ "${2:-}" != plain ]; then python3 - "$d/misc/l/src/lib.rs" <<'PYX'
import sys
p = sys.argv[1]
s = open(p).read()
a = "pub struct Ignore { pub until: Time, pub required_matches: Vec<String> }"
s = s.replace(a, a + "NLHASH[derive(De)]NLpub struct CritMsgIgnores(pub Vec<Ignore>);NLHASH[derive(De)]NLpub struct BugAlertAcks(pub Vec<BugAlertAck>);".replace("NL", chr(10)).replace("HASH", chr(35)))
b = "let _ = black_box(rmp_serde::from_slice::<Ignore>(b));"
s = s.replace(b, b + chr(10) + "        let _ = black_box(rmp_serde::from_slice::<CritMsgIgnores>(b));" + chr(10) + "        let _ = black_box(rmp_serde::from_slice::<BugAlertAcks>(b));")
assert s.count("CritMsgIgnores") == 2 and s.count("BugAlertAcks") == 2
open(p, "w").write(s)
PYX
fi
cd "$d/misc/b"
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$d/t" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true" cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu -j2 --features alerts
