#!/usr/bin/env bash
# Print the last exception with its final cause, which is what actually matters.
set -uo pipefail
docker logs ir-backend 2>&1 | tail -80 | grep -vE "site-packages|^\s+(await|return|result|raise|super|self|module|_bootstrap|config|server|runner|task)" | tail -30
