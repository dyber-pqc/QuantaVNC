#!/bin/sh
#
# QuantaVNC container entrypoint
#
# Environment:
#   VNC_PASSWORD        VNC password (required unless VNC_ALLOW_NO_AUTH=1)
#   VNC_ALLOW_NO_AUTH   set to 1 to allow PQKEMNone (encrypted, no password)
#   VNC_GEOMETRY        Xvfb screen, default 1280x800x24
#   VNC_PORT            listening port, default 5900
#   VNC_APP             program to run on the display, default xterm
#
# Any arguments are passed through to x0vncserver.

set -eu

VNC_GEOMETRY="${VNC_GEOMETRY:-1280x800x24}"
VNC_PORT="${VNC_PORT:-5900}"
VNC_APP="${VNC_APP:-xterm}"
VNC_DIR="${HOME}/.vnc"

umask 077
mkdir -p "${VNC_DIR}"

if [ -n "${VNC_PASSWORD:-}" ]; then
  printf '%s\n' "${VNC_PASSWORD}" | vncpasswd -f > "${VNC_DIR}/passwd"
  unset VNC_PASSWORD
  set -- -SecurityTypes PQKEMVnc -PasswordFile "${VNC_DIR}/passwd" "$@"
elif [ "${VNC_ALLOW_NO_AUTH:-0}" = "1" ]; then
  set -- -SecurityTypes PQKEMNone "$@"
else
  echo "quantavnc: set VNC_PASSWORD (or VNC_ALLOW_NO_AUTH=1)" >&2
  exit 1
fi

Xvfb :0 -screen 0 "${VNC_GEOMETRY}" -nolisten tcp &

i=0
while [ ! -e /tmp/.X11-unix/X0 ]; do
  i=$((i + 1))
  if [ "$i" -gt 100 ]; then
    echo "quantavnc: Xvfb did not start" >&2
    exit 1
  fi
  sleep 0.1
done

if [ -n "${VNC_APP}" ]; then
  DISPLAY=:0 ${VNC_APP} &
fi

exec x0vncserver -display :0 -rfbport "${VNC_PORT}" -PQCMode required "$@"
