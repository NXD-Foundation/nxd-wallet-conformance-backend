#!/bin/sh
set -eu
key=$(node --input-type=module -e 'import { verifierWrpacKeyPath } from "./utils/keyMaterialPaths.js"; console.log(verifierWrpacKeyPath())')
test -r "$key" || { echo "Missing WE BUILD test key at $key" >&2; exit 1; }
echo "Building a test image containing the WRPAC private key. Keep the image private." >&2
# BuildKit does not invalidate cached layers when secret contents change.
exec docker build --target webuild-test --no-cache-filter webuild-test \
  --secret "id=wrpac,src=$key" "$@" .
