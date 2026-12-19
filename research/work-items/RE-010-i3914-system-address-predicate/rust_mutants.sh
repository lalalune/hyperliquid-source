# Mutation controls for src/l1-shared/src/system_address.rs against the target vectors (copy under work/).
set -u
cd "$(dirname "$0")/../../.."
rm -rf work/re010-sysaddr-mutants && mkdir -p work/re010-sysaddr-mutants && cp -R src/l1-shared work/re010-sysaddr-mutants/
sed -i 's#path = "\.\./#path = "../../../src/#' work/re010-sysaddr-mutants/l1-shared/Cargo.toml
F=work/re010-sysaddr-mutants/l1-shared/src/system_address.rs
cp $F $F.orig
run() {
  cp $F.orig $F; python3 - "$F" "$1" "$2" <<'PY'
import sys
p, a, b = sys.argv[1:]
s = open(p).read(); assert s.count(a) >= 1, a; open(p, "w").write(s.replace(a, b, 1))
PY
  if CARGO_TARGET_DIR=work/re010-sysaddr-mutants/target cargo +1.95.0 test -q --offline --manifest-path work/re010-sysaddr-mutants/l1-shared/Cargo.toml --test system_address_115 >/dev/null 2>&1; then echo "SURVIVED: $3"; else echo "caught: $3"; fi
}
if CARGO_TARGET_DIR=work/re010-sysaddr-mutants/target cargo +1.95.0 test -q --offline --manifest-path work/re010-sysaddr-mutants/l1-shared/Cargo.toml --test system_address_115 >/dev/null 2>&1; then echo "baseline passes"; else echo "BASELINE FAILS"; exit 1; fi
run "99_999;" "100_000;" "index end 99_999 -> 100_000"
run "99_999;" "99_998;" "index end 99_999 -> 99_998"
run "[0x22; 20];" "[0x23; 20];" "0x22 address -> 0x23"
run "bytes[0] = 0x20;" "bytes[0] = 0x21;" "prefix 0x20 -> 0x21"
run "bytes[12 + i] = be[i];" "bytes[19 - i] = be[i];" "little-endian index"
run ".contains(address)" ".contains(address) || *address == token_system_address(SYSTEM_INDEX_END)" "inclusive upper bound"
run "token_system_address(0)..token" "token_system_address(1)..token" "lower index 0 -> 1"
cp $F.orig $F
