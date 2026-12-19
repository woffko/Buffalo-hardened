#!/bin/sh
# Tell a hardened BS-MP20 image from a vendor one.  Read-only: two GET
# requests without a session.  The answer bodies are not kept (on a vendor
# image the first one is the configuration, which holds the password).
# Usage: check_live.sh ADDRESS
set -u
[ $# -eq 1 ] || { echo "usage: $0 ADDRESS" >&2; exit 2; }
host=$1
hdr=$(curl -s -m 10 -D - -o /dev/null "http://$host/config_data.bin") || {
    echo "no answer from $host"; exit 3; }
if printf '%s' "$hdr" | grep -qi 'content-disposition'; then
    echo "config_data.bin: handed out without login -> VENDOR behaviour"
    result=vendor
else
    echo "config_data.bin: not handed out without login"
    result=hardened
fi
size=$(curl -s -m 10 -o /dev/null -w '%{size_download}' "http://$host/enginhidlogin.asp")
if [ "${size:-0}" -gt 0 ]; then
    echo "enginhidlogin.asp: served ($size bytes) -> VENDOR behaviour"
    result=vendor
else
    echo "enginhidlogin.asp: no answer"
fi
echo "result: $result"
[ "$result" = hardened ]
