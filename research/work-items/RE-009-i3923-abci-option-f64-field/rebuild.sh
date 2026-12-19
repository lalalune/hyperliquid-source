# Use a fresh work directory. Run from the checkout root, after cargo fetch --locked.
set -eu
d=$(dirname "$0")
out=$1
mkdir "$out"
for run in a second; do
    python3 -B "$d/build.py" "$out/$run" option
done
for variant in required narrow; do
    python3 -B "$d/build.py" "$out/a" "$variant"
    mkdir "$out/$variant"
    cp "$out"/a/target/release/deps/app-*.rcgu.o "$out/$variant/"
done
python3 -B "$d/build.py" "$out/a" option
