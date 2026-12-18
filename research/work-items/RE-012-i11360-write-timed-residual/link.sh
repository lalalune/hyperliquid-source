#!/bin/sh
# Link host build tools normally; retain only the final matched post-LTO objects.
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
out=
prev=
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then out=$arg; fi
  prev=$arg
done
case "$out" in
  */release/deps/h-*) exec "$here/../RE-012-node115-tcp-write-polls/link.sh" "$@" ;;
esac
# rustc treats a script linker as ld; translate its bare ld options for host cc.
response=$out.host-link-args
prev=
: > "$response"
for arg in "$@"; do
  if [ "$prev" = "-z" ]; then
    printf '%s\n' "-Wl,-z,$arg" >> "$response"
    prev=
    continue
  fi
  case "$arg" in
    -z) prev=-z ;;
    --*|-Bstatic|-Bdynamic|-O1)
      printf '%s\n' "-Wl,$arg" >> "$response" ;;
    *) printf '%s\n' "$arg" >> "$response" ;;
  esac
done
cc "@$response"
status=$?
rm -f "$response"
exit $status
