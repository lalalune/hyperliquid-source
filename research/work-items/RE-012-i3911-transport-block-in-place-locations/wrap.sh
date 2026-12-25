#!/bin/sh
# Runs rustc with the path mappings in $REMAP. As a wrapper, so that Cargo can reuse unchanged dependencies between builds.
exec "$@" $REMAP
