#!/bin/bash
# Provision an existing Standard keyspout account, or initialize it after reset.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $EUID == 0 && -t 0 && $# == 1 ]]
name=$1
uid=$(id -u "$name")
[[ $uid -gt 0 && $uid != "$(id -u keyspout)" && $(stat -f %u /dev/console) == "$uid" ]]
if [[ -f /Library/KeyspoutDesktop/operator.uid ]]; then
    [[ $(cat /Library/KeyspoutDesktop/operator.uid) == "$uid" ]]
fi
if id -Gn keyspout | tr ' ' '\n' | grep -Fxq admin; then
    echo "The keyspout account must be a standard account." >&2
    exit 1
fi
echo "Prepare Protected mode for $name. Enter the vault password only at the two hidden prompts."
sudo -n -H -u keyspout env -i HOME=/Users/keyspout USER=keyspout LOGNAME=keyspout PATH="$PATH" \
    /usr/local/bin/ksp install --mode protected --operator "$name" --yes --no-scheduler
echo "Owner setup completed. Reopen Operator and Vault."
