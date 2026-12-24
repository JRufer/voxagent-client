#!/bin/sh
# Sign approvals/next.json into approvals/current.txt.
#   approvals/sign.sh <private key file>
# Needs only OpenSSH. Asks for the key's password or a touch.
set -eu
key=${1:?usage: approvals/sign.sh <private key file>}
cd "$(dirname "$0")"
echo "You are about to approve these server builds:"
echo
cat next.json
echo
rm -f next.json.sig
ssh-keygen -Y sign -f "$key" -n voxagent-approvals next.json
cat next.json next.json.sig > current.txt
rm next.json next.json.sig
echo "Signed into approvals/current.txt. Commit and push it to publish it."
