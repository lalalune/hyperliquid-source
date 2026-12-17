set -eu
q=$(dirname "$0")
for mode in debug release; do
    p=work/i3926-release/$mode
    rustc --edition 2021 -O "$q/driver.rs" --extern adapter=work/libadapter.rlib -L dependency="$p/deps" --extern node115_certificate_caller="$p/libnode115_certificate_caller.rlib" -o work/i3926-unwind
    work/i3926-unwind
done
