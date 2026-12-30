#!/bin/bash
# Uninstall the pinned apps and service before Homebrew forgets the staging package.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $EUID == 0 ]]
cd /Library/KeyspoutSetup
if [[ -e /Library/KeyspoutDesktop ]]; then
    bash uninstall.sh
fi
echo 'The vault, account, installed CLI and recovery data remain on this Mac.'
