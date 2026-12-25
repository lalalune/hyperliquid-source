#!/usr/bin/env bash
# Run from a repository root, independently of git or a modified registry.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
export PYTHONDONTWRITEBYTECODE=1
checksum() {
    if command -v sha256sum >/dev/null; then
        sha256sum "$@"
    else
        shasum -a 256 "$@"
    fi
}
checksum -c "$p/INPUTS.sha256" >/dev/null
echo 'PASS 37 external inputs'
python3 -B "$p/replay.py"
for part in all code; do
    echo "proposal $part"
    python3 -B "$p/proposal.py" "$part" | checksum
done
case $# in
    0) ;;
    2)
        test "$1" = --rebuild
        checksum -c "$p/BUILD.sha256" >/dev/null
        bash "$p/build.sh" "$2"
        python3 -B "$p/objects.py" "$2"
        ;;
    *) echo 'usage: replay.sh [--rebuild new-output-directory]' >&2; exit 2 ;;
esac
