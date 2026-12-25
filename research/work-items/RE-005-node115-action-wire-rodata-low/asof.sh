# sourced: asof.sh COMMIT [own]. Work in a tree of links to this repository where the two action crates are as of COMMIT, for packets
# whose build scripts take line numbers or lock files of sources that changed later. Nothing in the repository is edited.
A=$T/asof-$1${2:-}; R0=$(pwd -P)
if [ ! -d "$A" ]; then
  mkdir -p "$A/src" "$A/$W"
  for x in "$R0"/* "$R0"/.cargo; do n=${x##*/}; case $n in src|research) ;; *) [ -e "$x" ] && ln -s "$x" "$A/$n";; esac; done
  for x in "$R0"/research/*; do n=${x##*/}; [ $n = work-items ] || ln -s "$x" "$A/research/$n"; done
  for x in "$R0"/$W/*; do ln -s "$x" "$A/$W/"; done
  for x in "$R0"/src/*; do case ${x##*/} in node115-alt-trading-action-serialize|node115-alt-trading-action-deserialize) ;; *) ln -s "$x" "$A/src/";; esac; done
  git -C "$R0" archive "$1" src/node115-alt-trading-action-serialize src/node115-alt-trading-action-deserialize | tar -x -C "$A"
fi
[ "${2:-}" = own ] && { [ -L "$A/work" ] && rm "$A/work"; mkdir -p "$A/work"; }   # for scripts that want a folder directly below work/
cd "$A"
