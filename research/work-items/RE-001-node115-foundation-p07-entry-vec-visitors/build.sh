#!/usr/bin/env bash
# Build the harness of RE-001-node115-foundation-p07-json-newtype-maps (feature second) into DIR; the compared objects
# are in DIR/release/deps. Pass v0 as a second argument for the label build. This packet adds no harness of its own.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
exec bash "$here/../RE-001-node115-foundation-p07-json-newtype-maps/build.sh" "$@"
