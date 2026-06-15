# eBPF Lab (Docker)

Ubuntu 24.04 container with the full eBPF toolchain:

- **BCC** — all python tools (`execsnoop`, `opensnoop`, `biolatency`, `tcpconnect`, ~100 more) plus `python3-bpfcc` bindings for your own scripts
- **bpftrace** — one-liner tracing language
- **libbpf-tools** — CO-RE versions of the BCC tools (no kernel headers needed)
- **bpftool / perf** — inspection and profiling
- **clang/llvm, libbpf-dev** — for compiling your own CO-RE programs

## Usage

```bash
docker compose up -d --build
docker compose exec ebpf bash
```

Inside the container:

```bash
# BCC tools (symlinked without the -bpfcc suffix)
execsnoop            # trace new processes
opensnoop            # trace open() calls
tcpconnect           # trace TCP connects

# bpftrace one-liner
bpftrace -e 'tracepoint:syscalls:sys_enter_openat { printf("%s %s\n", comm, str(args->filename)); }'

# your own python scripts (mounted from ./scripts)
python3 /scripts/hello_ebpf.py
python3 /scripts/exec_trace.py
```

## ebpf_report.py — run everything, get an HTML report

`scripts/ebpf_report.py` produces a self-contained, dark-mode HTML report with
**two tabs**:

**1. Tool runs** — discovers every eBPF tool in the container (all BCC tools,
all CO-RE libbpf-tools, plus bpftrace one-liners), runs each for a few seconds
against a synthetic workload (execs, file I/O, local TCP), and classifies the
result. Includes system info, a kernel BPF capability dump, and name/status
filters. Tools that cannot run in this environment (arch/header/TTY limits) are
listed as `EXCLUDED` with the reason rather than failing.

**2. Performance verification** — an eBPF health check across every Linux
subsystem (scheduler, memory, block I/O, filesystem, VFS, network, IRQ,
syscalls). Each check applies thresholds that flag `CRITICAL` / `WARN`
problems — e.g. run-queue latency, OOM kills, block-I/O latency, ext4 op
latency, TCP retransmits, connection latency, failed-syscall storms. It also
renders a **diagnostic matrix** cataloguing every class of critical problem per
subsystem and the eBPF probe(s) that surface it.

**3. Flame graph** — an interactive on-CPU flame graph captured with eBPF
(`profile`, sampled at 99 Hz). Rendered as a self-contained, zoomable inline
SVG (click a frame to zoom, button to reset) — no external JS libraries.

The report also has a **health score (0–100 + letter grade)** on the Summary
tab, **inline histogram charts** (SVG bars) for every latency distribution, a
**light/dark theme toggle** (persisted), an optional **baseline comparison**
that flags regressions vs a previous run, and a **CI exit code**.

```bash
docker exec ebpf-lab python3 /scripts/ebpf_report.py            # full run (~10 min)
docker exec ebpf-lab python3 /scripts/ebpf_report.py --perf-only # just perf + flame
docker exec ebpf-lab python3 /scripts/ebpf_report.py --skip-perf # just the tool sweep
docker exec ebpf-lab python3 /scripts/ebpf_report.py --only tcp # subset by regex
docker exec ebpf-lab python3 /scripts/ebpf_report.py -d 8 -j 2  # longer windows
docker exec ebpf-lab python3 /scripts/ebpf_report.py --flame-seconds 0   # skip flame graph
docker exec ebpf-lab python3 /scripts/ebpf_report.py --baseline /scripts/prev.json  # diff
docker exec ebpf-lab python3 /scripts/ebpf_report.py --fail-on critical # CI gate (exit 2)
```

Output lands in `scripts/ebpf_report.html` (plus `.json` sidecar) on the host
via the volume mount. Tool statuses: `OK`, `OK_EMPTY`, `NEEDS_ARGS`,
`UNSUPPORTED`, `EXCLUDED`, `FAIL_COMPILE`, `FAIL_RUNTIME`, `KILLED`. Perf
statuses: `CRITICAL`, `WARN`, `HEALTHY`, `INFO`, `NO_DATA`. `--fail-on
{none,warn,critical}` makes the process exit `2` when a problem at/above that
severity is found, for pipeline gating.

> Note: `/scripts` is a host bind mount, so deleting files there from inside
> the container deletes the host copies too. Don't `rm /scripts/ebpf_report.*`
> — that glob also matches `ebpf_report.py`.

## Notes for Docker Desktop on macOS

The container traces the kernel of Docker Desktop's **Linux VM**, not macOS.
That works fine for tracepoints, kprobes, and the CO-RE `libbpf-tools`.

One caveat: the VM kernel (LinuxKit) ships **without matching kernel headers**,
so classic BCC python scripts that compile against headers may fail with
"Unable to find kernel headers". If you hit that, prefer:

1. the `libbpf-tools` variants (e.g. `/usr/share/bcc/libbpf-tools/` or the
   `libbpf-tools` package binaries) — CO-RE, header-free
2. `bpftrace` — works against BTF (`/sys/kernel/btf/vmlinux`), no headers needed
3. running the same compose file on a real Linux host, where `/lib/modules`
   and `/usr/src` mounts provide proper headers

On a native Linux host everything works as-is.
