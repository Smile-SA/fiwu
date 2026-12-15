#!/bin/bash

# Generate a randomized test configuration: each program is allowed or blocked
printf '{\n    "default": "block"'
for app in ping dig curl openssl nc smtp imap ftp mqtt mysql redis snmp vpn; do
    printf ',\n    %-10s { "global": "%s" }' "\"$app\":" "$(shuf -e allowed blocked -n 1)"
done
printf '\n}\n'
