#!/usr/bin/env bash
set -euo pipefail
mkdir "$base/obj"
for arg in "$@";do
    case "$arg" in *.rcgu.o)
        if nm -S "$arg"|grep -E '0000000000000217 .*call_once_force|default_ref7DEFAULT' > /dev/null; then
            cp "$arg" "$base/obj/"
        fi
        ;;
    esac
done
exec cc "$@"
