#!/bin/bash
# On kernels without headers (e.g. Docker Desktop's LinuxKit VM), point the
# running kernel's build dir at the generic headers baked into the image so
# classic BCC python scripts can compile. Struct layouts may differ slightly
# from the real kernel — fine for tracepoints/helpers, verify struct reads.
KDIR="/lib/modules/$(uname -r)"
if [ ! -e "$KDIR/build" ]; then
    HDR=$(ls -d /usr/src/linux-headers-*-generic 2>/dev/null | head -1)
    if [ -n "$HDR" ] && mkdir -p "$KDIR" 2>/dev/null; then
        ln -sfn "$HDR" "$KDIR/build" 2>/dev/null \
            && echo "[entrypoint] linked $HDR -> $KDIR/build (no native headers for this kernel)"
    fi
fi
exec "$@"
