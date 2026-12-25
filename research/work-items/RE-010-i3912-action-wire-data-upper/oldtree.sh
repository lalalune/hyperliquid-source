#!/bin/bash
# oldtree.sh DIR COMMIT PATH...: a tree DIR whose files are links to the checkout, except that every PATH (a crate under src/ or a
# packet under research/work-items/) is taken from COMMIT. Two packets were built before their source crate changed.
set -e
R=$PWD; D=$1; C=$2; shift 2
mkdir -p "$D/src" "$D/research/work-items"
for k in src research/work-items; do for f in "$R/$k"/*; do
  p=$k/${f##*/}; case " $* " in *" $p "*) ;; *) ln -s "$f" "$D/$p";; esac
done; done
git archive "$C" "$@" | tar -x -C "$D"
