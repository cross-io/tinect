#!/usr/bin/env bash

set -euo pipefail

# Install Ubuntu packages on a CI runner. Arguments go to `apt-get install`.
#
# Hosted runner images ship third-party APT repositories that CI never uses.
# An outage in one of them makes `apt-get update` fail even when every Ubuntu
# index was refreshed, so a failed update is only a warning here. The install
# stays the check: it fails if any requested package cannot be resolved or
# downloaded, and APT still verifies each package against its signed indexes.

if ! sudo -n apt-get update; then
  echo "::warning title=apt-get update failed::installing from the package indexes that are available"
fi
sudo -n env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
