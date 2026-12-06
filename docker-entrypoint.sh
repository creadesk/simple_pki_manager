#!/bin/sh
set -eu

: "${HOST_UID:?HOST_UID fehlt}"
: "${HOST_GID:?HOST_GID fehlt}"
: "${HOST_UNAME:?HOST_UNAME fehlt}"
: "${HOST_GNAME:?HOST_GNAME fehlt}"

case "$HOST_UID:$HOST_GID" in
  *[!0-9:]*|'':*|*:'')
    echo "Ungültige UID/GID" >&2
    exit 1
    ;;
esac

PASSWD_FILE=/tmp/pki-passwd
GROUP_FILE=/tmp/pki-group

umask 077

printf '%s:x:%s:%s:Host user:/tmp:/usr/sbin/nologin\n' \
  "$HOST_UNAME" "$HOST_UID" "$HOST_GID" > "$PASSWD_FILE"

printf '%s:x:%s:\n' \
  "$HOST_GNAME" "$HOST_GID" > "$GROUP_FILE"

NSS_WRAPPER_LIB="$(find /usr/lib -name libnss_wrapper.so -print -quit)"

export NSS_WRAPPER_PASSWD="$PASSWD_FILE"
export NSS_WRAPPER_GROUP="$GROUP_FILE"
export LD_PRELOAD="$NSS_WRAPPER_LIB"
export USER="$HOST_UNAME"
export LOGNAME="$HOST_UNAME"
export HOME=/tmp

exec "$@"
