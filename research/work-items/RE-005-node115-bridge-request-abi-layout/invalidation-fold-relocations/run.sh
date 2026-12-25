set -eu
p=$(dirname "$0")
f=research/work-items/RE-009-i3923-bridge-message-token-fold-115
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -V
sha256sum "$f"/{verify.py,harness/{probe.rs,Cargo.toml,Cargo.lock}}
mkdir -p work
for n in 1 2; do
    python3 -B "$p/build.py" > "work/brfold$n"
done
cmp work/brfold1 work/brfold2
python3 -B "$p/place.py" work/brfold1 work/brfold2
