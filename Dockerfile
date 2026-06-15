FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

# Core eBPF stack:
#   bpfcc-tools     - all the BCC python tools (execsnoop, opensnoop, biolatency, ...)
#   python3-bpfcc   - BCC python bindings for writing your own scripts
#   bpftrace        - high-level tracing language
#   libbpf-dev      - CO-RE / libbpf development headers
#   linux-tools     - bpftool, perf
RUN apt-get update && apt-get install -y --no-install-recommends \
    bpfcc-tools \
    python3-bpfcc \
    bpftrace \
    libbpf-dev \
    libbpf-tools \
    linux-tools-common \
    linux-tools-generic \
    clang \
    llvm \
    gcc \
    make \
    pkg-config \
    libelf-dev \
    zlib1g-dev \
    python3 \
    python3-pip \
    python3-venv \
    iproute2 \
    iputils-ping \
    curl \
    strace \
    ltrace \
    vim \
    less \
    kmod \
    linux-headers-generic \
    && rm -rf /var/lib/apt/lists/*

# BCC tools land in /usr/sbin with a -bpfcc suffix (e.g. execsnoop-bpfcc).
# Add unsuffixed symlinks so `execsnoop`, `opensnoop`, etc. just work.
RUN for t in /usr/sbin/*-bpfcc; do \
        ln -sf "$t" "/usr/local/bin/$(basename "$t" -bpfcc)"; \
    done

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

WORKDIR /scripts

ENTRYPOINT ["/entrypoint.sh"]
CMD ["/bin/bash"]
