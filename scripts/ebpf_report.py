#!/usr/bin/env python3
"""ebpf_report — run every available eBPF tool and produce an HTML report.

Two parts, rendered as tabs in one self-contained HTML file:

  1. Tool runs       — discovers all BCC tools, all CO-RE libbpf-tools and a
                       set of bpftrace one-liners, runs each for a few seconds
                       against a synthetic workload, and classifies the result.
  2. Performance     — an eBPF-based health check across every Linux subsystem
     verification      (scheduler, memory, block I/O, filesystem, VFS, network,
                       IRQ, syscalls), each with thresholds that flag CRITICAL
                       problems, plus a catalogue of every eBPF probe you can
                       use to hunt critical problems per subsystem.

Usage:
    python3 ebpf_report.py [-d SECS] [-j JOBS] [-o report.html]
                           [--only REGEX] [--perf-only] [--skip-perf]
"""

import argparse
import concurrent.futures
import datetime
import glob
import html
import json
import os
import re
import signal
import socket
import subprocess
import threading
import time

# ============================================================ discovery

# Extra arguments so a tool does something useful unattended. A value may be a
# list, or a callable(ctx) -> list|None that resolves runtime targets (block
# device, victim PID, pts) discovered after the workload starts. Returning None
# leaves the tool as NEEDS_ARGS.
EXTRA_ARGS = {
    "funccount": ["vfs_*"],
    "funclatency": ["vfs_read"],
    "funcslower": ["vfs_read"],
    "stackcount": ["vfs_read"],
    "trace": ["do_sys_openat2"],
    "argdist": ["-C", "p::do_sys_openat2()"],
    # fs latency tools need an explicit filesystem; this container's writable
    # layer is overlay backed by ext4 (confirm with `mount | grep ext4`).
    "fsdist": ["-t", "ext4"],
    "fsslower": ["-t", "ext4"],
    # --- tools that just need a target supplied ---
    "biolatpcts": lambda c: [c["blockdev"]] if c["blockdev"] else None,
    "dirtop": ["-d", "/var", "1", "3"],
    "funcinterval": ["-d", "5", "vfs_read"],
    "ksnoop": ["do_sys_openat2"],            # libbpf: trace a kernel function
    "cobjnew": lambda c: ["-l", "c", str(c["vpid"])],   # malloc counts (uobjnew)
    "ttysnoop": lambda c: [c["pts"]] if c["pts"] else None,
    # the victim is a CPython exposing python:gc__start/done USDT probes, which
    # ugc needs (pid is positional, language via -l).
    "pythongc": lambda c: ["-l", "python", str(c["vpid"])],
}

# (category, name) -> reason. category "*" matches any. These cannot work in
# this environment, so they are listed in the report as EXCLUDED instead of
# being run (which is what "remove from the list" means here).
EXCLUDE = {
    ("*", "reset-ftrace"): "mutates global ftrace state rather than tracing",
    ("bcc", "kvmexit"): "requires an Intel CPU with KVM; this host is aarch64",
    ("bcc", "killsnoop"): "hangs on perf-buffer teardown on this kernel "
                          "(needs SIGKILL)",
    ("bcc", "cachetop"): "full-screen curses UI; needs a real TTY",
    ("libbpf", "javagc"): "requires a running JVM with USDT probes",
    # Classic BCC tools whose C compiles against kernel structs that do not
    # match the LinuxKit 6.12 kernel (no matching headers exist), so they can
    # never compile here. They work unchanged on a native Linux host.
    ("bcc", "slabratetop"): "BCC source won't compile against LinuxKit 6.12 "
                            "(header/struct mismatch)",
    ("bcc", "sofdsnoop"): "BCC source won't compile against LinuxKit 6.12 "
                          "(header/struct mismatch)",
    ("bcc", "sslsniff"): "BCC source won't compile against LinuxKit 6.12 "
                         "(header/struct mismatch)",
    ("bcc", "tcpcong"): "BCC source won't compile against LinuxKit 6.12 "
                        "(header/struct mismatch)",
    ("bcc", "tcpretrans"): "BCC source won't compile against LinuxKit 6.12 "
                           "(header/struct mismatch)",
    # USDT runtime tracers: need a live process of that language with USDT
    # probes. Only python (and perl) exist here; java/node/php/ruby/tcl don't.
    ("bcc", "javaflow"): "needs a running Java process with USDT probes",
    ("bcc", "javagc"): "needs a running Java process with USDT probes",
    ("bcc", "javaobjnew"): "needs a running Java process with USDT probes",
    ("bcc", "javathreads"): "needs a running Java process with USDT probes",
    ("bcc", "nodegc"): "needs a running Node.js process with USDT probes",
    ("bcc", "perlflow"): "needs a running Perl process with USDT probes",
    ("bcc", "phpflow"): "needs a running PHP process with USDT probes",
    ("bcc", "rubyflow"): "needs a running Ruby process with USDT probes",
    ("bcc", "rubygc"): "needs a running Ruby process with USDT probes",
    ("bcc", "rubyobjnew"): "needs a running Ruby process with USDT probes",
    ("bcc", "tclflow"): "needs a running Tcl process with USDT probes",
    ("bcc", "tclobjnew"): "needs a running Tcl process with USDT probes",
    # Database query tracers: need a live MySQL/PostgreSQL server to attach to.
    ("bcc", "dbslower"): "needs a running MySQL/PostgreSQL server",
    ("bcc", "dbstat"): "needs a running MySQL/PostgreSQL server",
    # Fault injection: deliberately injects kernel errors; not run for safety.
    ("bcc", "inject"): "kernel fault-injection tool; not run (would inject errors)",
    # uflow needs python:function__entry/return USDT probes, which Ubuntu's
    # python3 is not built with (only gc__/import__ probes are present).
    ("bcc", "pythonflow"): "Ubuntu's python3 lacks the function__entry USDT "
                           "probes uflow needs (only gc/import probes present)",
    # deadlock instruments pthread_mutex_lock/unlock; CPython's threading.Lock
    # is not a pthread mutex, so there's nothing for it to trace here.
    ("bcc", "deadlock"): "needs a process using pthread mutexes; CPython locks "
                         "aren't pthread_mutex_lock",
}

BPFTRACE_ONELINERS = {
    "bt-exec": 'tracepoint:syscalls:sys_enter_execve '
               '{ printf("%s -> %s\\n", comm, str(args->filename)); }',
    "bt-open": 'tracepoint:syscalls:sys_enter_openat '
               '{ printf("%s %s\\n", comm, str(args->filename)); }',
    "bt-tcp-connect": 'kprobe:tcp_connect { printf("connect by %s\\n", comm); }',
    "bt-syscall-count": 'tracepoint:raw_syscalls:sys_enter { @[comm] = count(); }',
    "bt-sched-switch": 'tracepoint:sched:sched_switch { @[args->next_comm] = count(); }',
    "bt-read-bytes": 'tracepoint:syscalls:sys_exit_read /args->ret > 0/ '
                     '{ @bytes = hist(args->ret); }',
    "bt-page-faults": 'software:page-faults:1 { @[comm] = count(); }',
}


def excluded_reason(category, name):
    return EXCLUDE.get((category, name)) or EXCLUDE.get(("*", name))


def find_bpftool():
    hits = sorted(glob.glob("/usr/lib/linux-tools-*/bpftool"))
    return hits[-1] if hits else "bpftool"


def libbpf_tool_paths():
    out = subprocess.run(["dpkg", "-L", "libbpf-tools"],
                         capture_output=True, text=True)
    paths = {}
    for line in out.stdout.splitlines():
        if re.search(r"/s?bin/[^/]+$", line) and os.access(line, os.X_OK):
            paths[os.path.basename(line)] = line
    return paths


def resolve_args(name, ctx):
    """Resolve EXTRA_ARGS for a tool. If a resolver can't find a target it
    returns None, and the tool runs argless (naturally classifying NEEDS_ARGS)."""
    spec = EXTRA_ARGS.get(name)
    if callable(spec):
        return spec(ctx) or []
    return spec or []


def discover_tools(libbpf, ctx):
    """Return [(category, name, argv, excluded_reason_or_None)]."""
    tools = []
    for path in sorted(glob.glob("/usr/sbin/*-bpfcc")):
        name = os.path.basename(path)[: -len("-bpfcc")]
        tools.append(("bcc", name, [path] + resolve_args(name, ctx),
                      excluded_reason("bcc", name)))
    for name, path in sorted(libbpf.items()):
        tools.append(("libbpf", name, [path] + resolve_args(name, ctx),
                      excluded_reason("libbpf", name)))
    for name, prog in BPFTRACE_ONELINERS.items():
        tools.append(("bpftrace", name, ["bpftrace", "-e", prog],
                      excluded_reason("bpftrace", name)))
    return tools


def resolve_ctx(victim_pid):
    """Discover runtime targets used by callable EXTRA_ARGS resolvers."""
    blockdev = None
    try:
        with open("/proc/mounts") as f:
            for ln in f:
                parts = ln.split()
                if len(parts) >= 3 and parts[2] == "ext4" \
                        and parts[0].startswith("/dev/"):
                    blockdev = parts[0]
                    break
    except OSError:
        pass
    pts = "0" if os.path.exists("/dev/pts/0") else None
    return {"blockdev": blockdev, "pts": pts, "vpid": victim_pid}


# ============================================================ workload


# A long-lived target for PID/USDT-based tools (deadlock, uobjnew, uflow/ugc):
# a CPython (has USDT probes) doing continuous mutex-guarded allocations across
# threads, so malloc/free, pthread mutex, and python USDT events all fire.
VICTIM_CODE = (
    "import threading,time,gc\n"
    "lk=threading.Lock()\n"
    "def w():\n"
    " while True:\n"
    "  with lk:\n"
    "   b=bytearray(8192); del b\n"
    "   a={}; a['self']=a; del a\n"        # reference cycle -> work for the GC
    "  time.sleep(0.004)\n"
    "def g():\n"
    " while True:\n"
    "  time.sleep(0.05); gc.collect()\n"  # fires python:gc__start/done for ugc
    "def c():\n"
    " t=0\n"
    " while True:\n"
    "  for i in range(20000): t+=i*i\n"   # modest on-CPU work for the flame graph
    "  time.sleep(0.01)\n"
    "for _ in range(3): threading.Thread(target=w,daemon=True).start()\n"
    "threading.Thread(target=g,daemon=True).start()\n"
    "threading.Thread(target=c,daemon=True).start()\n"
    "time.sleep(100000)\n"
)


class Workload:
    """Background noise so tracers have events: process execs, file
    reads/writes+fsync (to the ext4-backed layer), local TCP traffic, and a
    long-lived victim process for PID/USDT-targeted tools."""

    def __init__(self):
        self.stop = threading.Event()
        self.threads = []
        self.victim = subprocess.Popen(
            ["python3", "-c", VICTIM_CODE],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.victim_pid = self.victim.pid
        self.server = socket.socket()
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(16)
        self.port = self.server.getsockname()[1]

    def _accept_loop(self):
        self.server.settimeout(0.5)
        while not self.stop.is_set():
            try:
                conn, _ = self.server.accept()
                conn.recv(64)
                conn.close()
            except (socket.timeout, OSError):
                continue

    def _noise_loop(self):
        tmp = "/var/tmp/ebpf_report_workload.dat"
        while not self.stop.is_set():
            subprocess.run(["/bin/ls", "/tmp"], capture_output=True)
            subprocess.run(["/usr/bin/uptime"], capture_output=True)
            try:
                with open(tmp, "wb") as f:
                    f.write(os.urandom(262144))
                    f.flush()
                    os.fsync(f.fileno())
                with open(tmp, "rb") as f:
                    f.read()
                with open("/etc/passwd", "rb") as f:
                    f.read()
                with socket.create_connection(("127.0.0.1", self.port), 1) as c:
                    c.sendall(b"ping")
                socket.getaddrinfo("localhost", 80)
            except OSError:
                pass
            self.stop.wait(0.2)

    def start(self):
        for fn in (self._accept_loop, self._noise_loop, self._noise_loop):
            t = threading.Thread(target=fn, daemon=True)
            t.start()
            self.threads.append(t)

    def shutdown(self):
        self.stop.set()
        for t in self.threads:
            t.join(timeout=2)
        self.victim.terminate()
        try:
            self.victim.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.victim.kill()
        self.server.close()


# ============================================================ running


def run_proc(argv, window, signalled):
    """Run argv. If signalled, SIGINT it after `window` seconds (BCC and many
    libbpf tools print their summary on Ctrl-C). Otherwise wait up to `window`
    for it to self-terminate. Returns
    (rc, elapsed, stdout, stderr, interrupted, killed) where `interrupted`
    means we stopped a still-running tool with SIGINT (its nonzero exit is
    then expected, not an error) and `killed` means SIGINT didn't work and we
    had to SIGKILL."""
    env = {**os.environ, "PYTHONUNBUFFERED": "1", "TERM": "xterm"}
    started = time.monotonic()
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True,
                                start_new_session=True, env=env)
    except OSError as exc:
        return None, 0.0, "", str(exc), False, False

    try:
        out, err = proc.communicate(timeout=window)
        return proc.returncode, time.monotonic() - started, out, err, False, False
    except subprocess.TimeoutExpired:
        pass

    if signalled:
        os.killpg(proc.pid, signal.SIGINT)
        try:
            out, err = proc.communicate(timeout=10)
            return (proc.returncode, time.monotonic() - started, out, err,
                    True, False)
        except subprocess.TimeoutExpired:
            pass
    os.killpg(proc.pid, signal.SIGKILL)
    out, err = proc.communicate()
    return proc.returncode, time.monotonic() - started, out, err, True, True


def run_tool(category, name, argv, duration):
    budget = duration + (8 if category == "bcc" else 3)
    rc, elapsed, out, err, interrupted, killed = run_proc(
        argv, budget, signalled=True)
    if interrupted or killed:
        # The tool ran the full trace window and we stopped it; a nonzero exit
        # from SIGINT is normal. Judge it by whether it captured anything.
        # (A BCC teardown hang that still printed output counts as OK.)
        if out.strip():
            status = "OK"
        elif killed:
            status = "KILLED"
        else:
            status = "OK_EMPTY"
    else:
        status = classify(rc, out, err)
    return {
        "category": category, "name": name, "cmd": " ".join(argv),
        "status": status, "rc": rc, "elapsed": round(elapsed, 1),
        "stdout": truncate(out), "stderr": truncate(err),
    }


def classify(rc, out, err):
    if re.search(r"Unable to find kernel headers|Failed to compile", err):
        return "FAIL_COMPILE"
    low = err.lower()
    if re.search(r"failed to init perf sampling|term environment variable",
                 low):
        return "UNSUPPORTED"
    if rc not in (0, None):
        if "usage:" in low or "the following arguments are required" in low:
            return "NEEDS_ARGS"
        if re.search(r"not (supported|found|exist)|no such|invalid argument",
                     low):
            return "UNSUPPORTED"
        if "traceback" in low and not out.strip():
            return "FAIL_RUNTIME"
        return "FAIL_RUNTIME"
    return "OK" if out.strip() else "OK_EMPTY"


def truncate(text, max_lines=120, max_chars=15000):
    text = (text or "")[:max_chars]
    lines = text.splitlines()
    if len(lines) > max_lines:
        lines = lines[:max_lines] + [f"... ({len(lines) - max_lines} more lines)"]
    return "\n".join(lines)


# ============================================================ perf checks
#
# Each check runs one eBPF probe, parses its output, and applies thresholds
# to flag a CRITICAL problem in a Linux subsystem. evaluate(out) returns
# (status, metric_string).

PERF_STATUS = ("CRITICAL", "WARN", "HEALTHY", "INFO", "NO_DATA")


def parse_hist(out):
    """Parse BCC/libbpf histograms. Handles 'a -> b : count' ranges and
    'value : count' single buckets. Returns (total, max_upper_with_count)."""
    total, max_ub = 0, 0
    for line in out.splitlines():
        m = re.search(r"(\d+)\s*->\s*(\d+)\s*:\s*(\d+)", line)
        if m:
            cnt = int(m.group(3))
            total += cnt
            if cnt > 0:
                max_ub = max(max_ub, int(m.group(2)))
            continue
        m = re.match(r"\s*(\d+)\s*:\s*(\d+)\s*(\||$)", line)
        if m:
            cnt = int(m.group(2))
            total += cnt
            if cnt > 0:
                max_ub = max(max_ub, int(m.group(1)))
    return total, max_ub


def parse_hist_buckets(out):
    """Parse a histogram into ordered (label, count) buckets for charting.
    Returns [] if the output isn't a histogram."""
    buckets = []
    for line in out.splitlines():
        m = re.search(r"(\d+)\s*->\s*(\d+)\s*:\s*(\d+)", line)
        if m:
            buckets.append((f"{m.group(1)}-{m.group(2)}", int(m.group(3))))
            continue
        m = re.match(r"\s*(\d+)\s*:\s*(\d+)\s*(\||$)", line)
        if m:
            buckets.append((m.group(1), int(m.group(2))))
    return buckets


def hist_latency_eval(unit_us, warn_us, crit_us):
    """Build an evaluator for a latency histogram in microseconds."""
    def ev(out):
        total, max_ub = parse_hist(out)
        if total == 0:
            return "NO_DATA", "no samples in window"
        ms = max_ub / 1000.0
        status = ("CRITICAL" if max_ub >= crit_us else
                  "WARN" if max_ub >= warn_us else "HEALTHY")
        return status, f"worst latency reached {ms:.1f} ms ({total} samples)"
    return ev


def hist_value_eval(warn, crit, label):
    def ev(out):
        total, max_v = parse_hist(out)
        if total == 0:
            return "NO_DATA", "no samples in window"
        status = ("CRITICAL" if max_v >= crit else
                  "WARN" if max_v >= warn else "HEALTHY")
        return status, f"max {label} = {max_v} ({total} samples)"
    return ev


def presence_eval(line_re, warn_n, crit_n, label):
    pat = re.compile(line_re)
    def ev(out):
        n = sum(1 for ln in out.splitlines() if pat.search(ln))
        status = ("CRITICAL" if n >= crit_n else
                  "WARN" if n >= warn_n else "HEALTHY")
        return status, f"{n} {label}"
    return ev


def bpftrace_count_eval(warn_n, crit_n, label):
    def ev(out):
        m = re.search(r"@\w*:\s*(\d+)", out)
        n = int(m.group(1)) if m else 0
        status = ("CRITICAL" if n >= crit_n else
                  "WARN" if n >= warn_n else "HEALTHY")
        return status, f"{n} {label}"
    return ev


def tcpconnlat_eval(out):
    """Parse the trailing LAT(ms) column of libbpf tcpconnlat."""
    lats = []
    for ln in out.splitlines():
        m = re.search(r"(\d+\.\d+)\s*$", ln)
        if m:
            lats.append(float(m.group(1)))
    if not lats:
        return "NO_DATA", "no connections traced in window"
    mx = max(lats)
    status = ("CRITICAL" if mx >= 1000 else "WARN" if mx >= 100 else "HEALTHY")
    return status, f"max connect latency {mx:.2f} ms ({len(lats)} connections)"


def syscount_fail_eval(out):
    """Flag error storms: a non-futex syscall failing at high rate. futex
    returns EAGAIN/ETIMEDOUT constantly under normal load, so it's ignored."""
    worst_name, worst = None, 0
    for ln in out.splitlines():
        m = re.match(r"\s*(\w+)\s+(\d+)\s*$", ln)
        if m and m.group(1).upper() != "SYSCALL":
            name, cnt = m.group(1), int(m.group(2))
            if name != "futex" and cnt > worst:
                worst_name, worst = name, cnt
    if worst_name is None:
        return "HEALTHY", "no significant syscall failures"
    status = ("CRITICAL" if worst >= 10000 else
              "WARN" if worst >= 1000 else "HEALTHY")
    return status, f"top failing syscall: {worst_name} x{worst}"


def info_eval(out):
    return ("INFO", "baseline captured") if out.strip() else ("NO_DATA", "no output")


def build_perf_checks(libbpf):
    """Return runnable perf checks given the resolved libbpf tool paths.
    mode: 'exit' = self-terminates via interval/count; 'signal' = SIGINT."""
    L = lambda n: libbpf.get(n)
    bcc = lambda n: f"/usr/sbin/{n}-bpfcc" if os.path.exists(
        f"/usr/sbin/{n}-bpfcc") else None
    bt = lambda prog: ["bpftrace", "-e", prog]

    raw = [
        # subsystem, label, argv, mode, window, evaluate
        ("CPU / scheduler", "Run-queue latency (scheduler delay)",
         [L("runqlat"), "5", "1"], "exit", 9,
         hist_latency_eval("us", 4000, 20000)),
        ("CPU / scheduler", "Tasks delayed > 10 ms before running",
         [L("runqslower"), "10000"], "signal", 6,
         # match only real event rows (leading HH:MM:SS timestamp), not the
         # tool's banner/header lines which also contain digits
         presence_eval(r"^\d\d:\d\d:\d\d", 1, 20, "tasks waited > 10 ms")),
        ("CPU / scheduler", "Run-queue length (CPU saturation)",
         [L("runqlen"), "5", "1"], "exit", 9,
         hist_value_eval(4, 8, "runqueue length")),
        ("CPU / scheduler", "On-CPU time distribution",
         [L("cpudist"), "5", "1"], "exit", 9, info_eval),
        ("Memory", "OOM kills",
         [L("oomkill")], "signal", 5,
         presence_eval(r"Triggered by|oom_kill", 1, 1, "OOM kills")),
        ("Memory", "Major page faults (swapping / thrashing)",
         bt('software:major-faults:1 { @ = count(); }'), "signal", 5,
         bpftrace_count_eval(100, 1000, "major faults")),
        ("Memory", "Page-cache activity",
         [bcc("cachestat"), "1", "3"], "exit", 6, info_eval),
        ("Block I/O", "Block device I/O latency",
         [L("biolatency"), "5", "1"], "exit", 9,
         hist_latency_eval("us", 10000, 100000)),
        ("Block I/O", "I/O access pattern (random vs sequential)",
         [L("biopattern"), "1", "3"], "exit", 6, info_eval),
        ("Filesystem", "ext4 operation latency",
         [L("ext4dist"), "5", "1"], "exit", 9,
         hist_latency_eval("us", 10000, 100000)),
        ("Filesystem", "VFS operation rates",
         [L("vfsstat"), "1", "3"], "exit", 6, info_eval),
        ("Network / TCP", "TCP retransmits (packet loss / congestion)",
         bt('tracepoint:tcp:tcp_retransmit_skb { @ = count(); }'),
         "signal", 5, bpftrace_count_eval(1, 20, "retransmits")),
        ("Network / TCP", "TCP connection latency",
         [L("tcpconnlat")], "signal", 5, tcpconnlat_eval),
        ("Network / TCP", "TCP resets sent",
         bt('kprobe:tcp_send_active_reset { @ = count(); }'), "signal", 5,
         bpftrace_count_eval(1, 50, "active resets")),
        ("Syscalls", "Failed syscalls (error storms)",
         [L("syscount"), "-x", "-d", "5"], "exit", 9, syscount_fail_eval),
        ("IRQ", "Soft IRQ service time",
         [L("softirqs"), "5", "1"], "exit", 9, info_eval),
    ]

    checks = []
    for subsystem, label, argv, mode, window, ev in raw:
        if not argv or argv[0] is None:
            checks.append({"subsystem": subsystem, "label": label,
                           "cmd": "(tool not installed)", "status": "NO_DATA",
                           "metric": "tool unavailable in this image",
                           "output": ""})
            continue
        checks.append({"subsystem": subsystem, "label": label, "argv": argv,
                       "mode": mode, "window": window, "evaluate": ev})
    return checks


def run_perf_checks(checks):
    results = []
    total = sum(1 for c in checks if "argv" in c)
    done = 0
    for c in checks:
        if "argv" not in c:                 # unavailable tool placeholder
            results.append(c)
            continue
        rc, elapsed, out, err, interrupted, killed = run_proc(
            c["argv"], c["window"], signalled=(c["mode"] == "signal"))
        if killed and not out.strip():
            status, metric = "NO_DATA", "probe killed (no output)"
        elif re.search(r"Unable to find kernel headers|Failed to compile|"
                       r"not supported|No such file", err) and not out.strip():
            status, metric = "NO_DATA", "probe unsupported on this kernel"
        else:
            status, metric = c["evaluate"](out or err)
        done += 1
        print(f"[perf {done}/{total}] {c['label'][:42]:<42} {status:<9} "
              f"{metric}", flush=True)
        results.append({"subsystem": c["subsystem"], "label": c["label"],
                        "cmd": " ".join(c["argv"]), "status": status,
                        "metric": metric, "output": truncate(out or err)})
    return results


# Catalogue: every class of critical problem per subsystem and the eBPF
# probe(s) that surface it. Shown in the Performance tab so the report
# documents "all possibilities to find critical problems", not just what ran.
DIAGNOSTIC_MATRIX = [
    ("CPU / scheduler", "CPU saturation / run-queue backlog",
     "runqlat, runqlen, runqslower",
     "scheduler delay (wake -> run) climbs into ms; long runqueues"),
    ("CPU / scheduler", "Noisy-neighbour / CPU hogs",
     "profile, cpudist, cpuwalk, runqslower",
     "on-CPU stacks dominated by one path; tasks starved of CPU"),
    ("CPU / scheduler", "Involuntary context-switch storms",
     "cpudist, bpftrace sched:sched_switch",
     "very high switch rate, tiny on-CPU slices"),
    ("Off-CPU / latency", "Blocking / lock contention / I/O waits",
     "offcputime, offwaketime, wakeuptime",
     "long off-CPU stacks waiting on locks, I/O or sleeps"),
    ("Memory", "OOM kills",
     "oomkill", "any OOM kill event is critical"),
    ("Memory", "Swapping / thrashing",
     "bpftrace major-faults, swapin, memleak",
     "sustained major page faults; rising swap-in rate"),
    ("Memory", "Leaks / unbounded growth",
     "memleak", "outstanding allocations grow without being freed"),
    ("Memory", "Cache inefficiency",
     "cachestat, cachetop", "low page-cache hit ratio under load"),
    ("Block I/O", "Slow disks / device latency",
     "biolatency, biosnoop, biotop",
     "I/O completion latency reaches tens-hundreds of ms"),
    ("Block I/O", "Seek-bound random I/O",
     "biopattern", "high %random with low throughput"),
    ("Block I/O", "Queue / saturation",
     "biostacks, bitesize", "deep queueing, large/irregular request sizes"),
    ("Filesystem", "Slow filesystem ops",
     "ext4dist/xfsdist/fsdist, ext4slower/fsslower",
     "read/write/open/fsync latency spikes into ms"),
    ("Filesystem", "fsync / journal stalls",
     "fsslower, ext4slower", "individual fsync calls over the threshold"),
    ("VFS", "VFS-level error/op anomalies",
     "vfsstat, vfscount, filelife, filetop",
     "op-rate cliffs; short-lived file churn"),
    ("Network / TCP", "Packet loss / retransmits",
     "tcpretrans, tcp:tcp_retransmit_skb, tcpdrop",
     "any sustained retransmits or drops"),
    ("Network / TCP", "Connection latency / SYN backlog",
     "tcpconnlat, tcpsynbl, tcpconnect",
     "high connect latency; SYN backlog filling"),
    ("Network / TCP", "Resets / churn / state thrash",
     "tcpstates, tcplife, tcptracer",
     "RST storms, very short-lived or rapidly cycling connections"),
    ("Network", "DNS / name-resolution latency",
     "gethostlatency", "slow getaddrinfo / DNS lookups"),
    ("Network", "Socket / queue drops",
     "sockstat, so* tools, bpftrace kfree_skb",
     "kernel dropping packets at the socket/qdisc layer"),
    ("Syscalls", "Error storms / failing syscalls",
     "syscount -x, errsnoop, trace",
     "a syscall returning errors at high rate (EMFILE, ENOMEM, EAGAIN)"),
    ("Syscalls", "Slow syscalls",
     "syscount -L, funcslower", "syscall latency outliers"),
    ("IRQ / softirq", "Interrupt overload",
     "hardirqs, softirqs, bpftrace irq:",
     "one IRQ/softirq (often net_rx) consuming excessive CPU time"),
    ("Process / exec", "Unexpected execs / short-lived procs / fork bombs",
     "execsnoop, exitsnoop, killsnoop",
     "unexpected process spawns; bursts of fork/exit"),
    ("Security", "Privilege / capability / suspicious activity",
     "capable, opensnoop, bindsnoop, setuids, elfsnoop",
     "unexpected capability checks, binds, setuid calls, file opens"),
]


# ============================================================ flame graph


def capture_flamegraph(duration):
    """System-wide on-CPU profiling via `profile` -> folded stacks
    (frame;frame;... count). Empty string if profiling is unavailable."""
    prof = "/usr/sbin/profile-bpfcc"
    if not os.path.exists(prof):
        return ""
    rc, _, out, err, _, _ = run_proc(
        [prof, "-F", "99", "-f", str(duration)], duration + 8, signalled=False)
    return out or ""


def parse_folded(text):
    """Fold collapsed stacks into a tree: {name, value, children:{name:node}}."""
    root = {"name": "all", "value": 0, "children": {}}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            stack, cnt = line.rsplit(" ", 1)
            cnt = int(cnt)
        except ValueError:
            continue
        node = root
        root["value"] += cnt
        for frame in stack.split(";"):
            frame = frame or "[unknown]"
            child = node["children"].get(frame)
            if child is None:
                child = {"name": frame, "value": 0, "children": {}}
                node["children"][frame] = child
            child["value"] += cnt
            node = child
    return root


def flame_layout(root):
    """Flatten the tree into rectangles with fractional x/width per depth.
    Returns (rects, max_depth, total_samples)."""
    total = root["value"] or 1
    rects = []
    max_depth = [0]

    def walk(node, depth, x0):
        rects.append({"name": node["name"], "val": node["value"],
                      "depth": depth, "x0": x0, "w0": node["value"] / total})
        max_depth[0] = max(max_depth[0], depth)
        cx = x0
        for name in sorted(node["children"]):
            child = node["children"][name]
            walk(child, depth + 1, cx)
            cx += child["value"] / total

    walk(root, 0, 0.0)
    return rects, max_depth[0], total


# ============================================================ scoring / baseline

# Health score: start at 100, subtract per finding by severity.
SCORE_PENALTY = {"CRITICAL": 25, "WARN": 6, "FAIL_RUNTIME": 10,
                 "FAIL_COMPILE": 4, "KILLED": 10}


def health_score(results, perf):
    score = 100
    for r in perf:
        score -= SCORE_PENALTY.get(r["status"], 0)
    for r in results:
        score -= SCORE_PENALTY.get(r["status"], 0)
    score = max(0, min(100, score))
    grade = ("A" if score >= 90 else "B" if score >= 75 else
             "C" if score >= 60 else "D" if score >= 40 else "F")
    return score, grade


# Worse-than ordering for regression detection.
_PERF_RANK = {"HEALTHY": 0, "INFO": 0, "NO_DATA": 0, "WARN": 1, "CRITICAL": 2}


def baseline_diff(perf, baseline_path):
    """Compare current perf statuses to a previous run's JSON. Returns a list of
    (label, old_status, new_status, kind) where kind is 'regressed'|'improved'."""
    try:
        with open(baseline_path) as f:
            base = json.load(f)
    except (OSError, ValueError):
        return None
    prev = {r["label"]: r["status"] for r in base.get("perf", [])}
    diffs = []
    for r in perf:
        old = prev.get(r["label"])
        if old is None or old == r["status"]:
            continue
        new_rank = _PERF_RANK.get(r["status"], 0)
        old_rank = _PERF_RANK.get(old, 0)
        if new_rank > old_rank:
            diffs.append((r["label"], old, r["status"], "regressed"))
        elif new_rank < old_rank:
            diffs.append((r["label"], old, r["status"], "improved"))
    return diffs


# ============================================================ system info


def sh(cmd):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=30)
        return (p.stdout + p.stderr).strip()
    except (subprocess.TimeoutExpired, OSError) as exc:
        return f"<failed: {exc}>"


def system_info():
    bpftool = find_bpftool()
    return {
        "Kernel": sh("uname -srmo"),
        "Distro": sh(". /etc/os-release && echo $PRETTY_NAME"),
        "Architecture": sh("uname -m"),
        "BTF": "available (/sys/kernel/btf/vmlinux)"
               if os.path.exists("/sys/kernel/btf/vmlinux") else "NOT available",
        "bpftrace": sh("bpftrace --version"),
        "BCC": sh("dpkg-query -W -f '${Version}' bpfcc-tools"),
        "libbpf-tools": sh("dpkg-query -W -f '${Version}' libbpf-tools"),
        "clang": sh("clang --version | head -1"),
        "bpftool": sh(f"{bpftool} version | head -1"),
    }


def capability_dump():
    bpftool = find_bpftool()
    return {
        "bpftool feature probe (truncated)":
            truncate(sh(f"{bpftool} feature probe kernel 2>&1"), max_lines=80),
        "Loaded BPF programs (bpftool prog show)":
            truncate(sh(f"{bpftool} prog show 2>&1")),
        "BPF maps (bpftool map show)":
            truncate(sh(f"{bpftool} map show 2>&1")),
    }


# ============================================================ report

STATUS_META = {
    "OK":           ("ok",       "captured events"),
    "OK_EMPTY":     ("okempty",  "ran clean, no events"),
    "NEEDS_ARGS":   ("needs",    "requires arguments (e.g. a PID)"),
    "UNSUPPORTED":  ("unsup",    "kernel/feature not available"),
    "EXCLUDED":     ("excl",     "removed: can't run in this environment"),
    "FAIL_COMPILE": ("fail",     "BPF compilation failed"),
    "FAIL_RUNTIME": ("fail",     "runtime error"),
    "KILLED":       ("fail",     "hung, had to SIGKILL"),
}

PERF_META = {
    "CRITICAL": ("crit",    "critical problem detected"),
    "WARN":     ("warn",    "elevated — investigate"),
    "HEALTHY":  ("ok",      "within healthy thresholds"),
    "INFO":     ("info",    "baseline metric (no threshold)"),
    "NO_DATA":  ("unsup",   "no samples / probe unavailable"),
}

# tobiasworkstech "Circuit Teal" brand icon (geometric-T circuit badge),
# inlined so the report stays self-contained. See the tobiasworkstech brand guide.
LOGO_SVG = """<svg class="logo" viewBox="0 0 256 256" role="img" aria-label="TobiasWorks Tech logo">
<defs><linearGradient id="tealFace" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#6FFFE9"/><stop offset="0.35" stop-color="#5BC0BE"/>
<stop offset="1" stop-color="#3FA7A5"/></linearGradient></defs>
<circle cx="128" cy="128" r="124" fill="#0B1E2D"/>
<circle cx="128" cy="128" r="121" fill="none" stroke="#5BC0BE" stroke-width="5"/>
<circle cx="128" cy="128" r="106" fill="none" stroke="#3A506B" stroke-width="2" stroke-dasharray="5 7"/>
<g stroke="#5BC0BE" stroke-width="2.5" fill="none" opacity="0.85">
<path d="M128 30 v16"/><path d="M128 226 v-16"/><path d="M36 128 h18"/><path d="M220 128 h-18"/>
<path d="M63 63 l13 13"/><path d="M193 63 l-13 13"/><path d="M63 193 l13 -13"/><path d="M193 193 l-13 -13"/></g>
<g fill="#6FFFE9"><circle cx="128" cy="50" r="4"/><circle cx="128" cy="206" r="4"/>
<circle cx="58" cy="128" r="4"/><circle cx="198" cy="128" r="4"/>
<rect x="72" y="72" width="8" height="8" rx="1.5"/><rect x="176" y="72" width="8" height="8" rx="1.5"/>
<rect x="72" y="176" width="8" height="8" rx="1.5"/><rect x="176" y="176" width="8" height="8" rx="1.5"/></g>
<path d="M85 83 h96 v26 h-34 v74 h-28 v-74 h-34 z" fill="#14324A" transform="translate(5,5)"/>
<path d="M85 83 h96 v26 h-34 v74 h-28 v-74 h-34 z" fill="url(#tealFace)"/>
<path d="M85 83 h96 v6 h-96 z" fill="#6FFFE9" opacity="0.9"/></svg>"""

CSS = """
:root{
 --twt-navy-900:#0b1e2d;--twt-navy-700:#14324a;--twt-slate-600:#2d3e50;
 --twt-steel-500:#3a506b;--twt-teal-400:#5bc0be;--twt-teal-600:#2d8b89;
 --twt-mint-300:#6fffe9;--twt-cloud-300:#b8c5d0;--twt-white:#fff;
 --twt-success:#4ade80;--twt-warning:#ffc857;--twt-error:#ff6b6b;
 --twt-font-ui:Inter,'SF Pro Display','Helvetica Neue',Arial,sans-serif;
 --twt-font-code:'JetBrains Mono','Fira Code','SF Mono',Menlo,monospace;
 /* semantic theme aliases (dark defaults) — these flip for light */
 --bg:var(--twt-navy-900);--surface:var(--twt-navy-700);--surface-2:#08161f;
 --border:var(--twt-steel-500);--text:var(--twt-white);--muted:var(--twt-cloud-300);
 --accent:var(--twt-teal-400);--accent-on:var(--twt-navy-900);
 --heading:var(--twt-white);--h3:var(--twt-mint-300);
}
/* light theme — see brand tokens/colors.css [data-twt-theme='light'] */
:root[data-twt-theme='light']{
 --bg:#ffffff;--surface:#f2f5f8;--surface-2:#eef2f6;
 --border:var(--twt-cloud-300);--text:var(--twt-navy-900);--muted:var(--twt-steel-500);
 --accent:var(--twt-teal-600);--accent-on:#ffffff;
 --heading:var(--twt-navy-900);--h3:var(--twt-teal-600);
}
body{font:14px/1.5 var(--twt-font-ui);margin:0;background:var(--bg);color:var(--text)}
.wrap{max-width:1150px;margin:0 auto;padding:24px}
h1{color:var(--heading);margin:0 0 4px;font-weight:800;letter-spacing:.01em}
h2{color:var(--heading);border-bottom:1px solid var(--border);padding-bottom:6px;margin-top:34px}
h3{color:var(--h3);margin-top:24px}
table{border-collapse:collapse;width:100%;margin:8px 0}
td,th{padding:6px 10px;border:1px solid var(--border);text-align:left;vertical-align:top}
th{background:var(--surface);color:var(--muted)}
code{font-family:var(--twt-font-code);color:var(--accent)}
.masthead{border-bottom:2px solid var(--twt-teal-600);padding-bottom:16px;margin-bottom:6px}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:14px}
.logo{width:46px;height:46px;flex:none}
.wordmark{font-weight:800;font-size:19px;letter-spacing:.06em;color:var(--heading)}
.wordmark span{color:var(--accent)}
.tagline{font-size:11px;letter-spacing:.25em;text-transform:uppercase;color:var(--muted);margin-top:2px}
.themebtn{margin-left:auto;align-self:flex-start;background:var(--surface);color:var(--text);
border:1px solid var(--border);border-radius:20px;padding:7px 15px;cursor:pointer;
font:600 12px var(--twt-font-ui);white-space:nowrap}
.themebtn:hover{border-color:var(--accent);color:var(--accent)}
.cards{display:flex;gap:12px;flex-wrap:wrap;margin:16px 0}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;padding:12px 18px;min-width:104px}
.card .n{font-size:25px;font-weight:800;color:var(--accent)}.card .l{color:var(--muted);font-size:12px}
.badge{display:inline-block;padding:1px 9px;border-radius:10px;font-size:12px;font-weight:700;white-space:nowrap}
.b-ok{background:var(--twt-success);color:var(--twt-navy-900)}
.b-okempty{background:var(--twt-teal-600);color:var(--twt-white)}
.b-needs{background:var(--twt-warning);color:var(--twt-navy-900)}
.b-unsup{background:var(--twt-steel-500);color:var(--twt-white)}
.b-excl{background:var(--twt-slate-600);color:var(--twt-mint-300)}
.b-fail{background:var(--twt-error);color:var(--twt-navy-900)}
.b-crit{background:var(--twt-error);color:var(--twt-navy-900)}
.b-warn{background:var(--twt-warning);color:var(--twt-navy-900)}
.b-info{background:var(--twt-teal-600);color:var(--twt-white)}
details{border:1px solid var(--border);border-radius:6px;margin:6px 0;background:var(--surface)}
summary{padding:8px 12px;cursor:pointer;display:flex;gap:10px;align-items:center}
summary .name{font-weight:600;min-width:240px}summary .t{color:var(--muted);font-size:12px;margin-left:auto}
pre{background:var(--surface-2);border:1px solid var(--border);border-radius:6px;padding:10px;overflow-x:auto;
font:12px/1.45 var(--twt-font-code);white-space:pre-wrap;margin:8px 12px;color:var(--text)}
.cmd{color:var(--accent);font-size:12px;padding:0 12px;font-family:var(--twt-font-code)}
#filter{background:var(--surface-2);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:8px 12px;width:300px;margin:8px 0}
.fbtn{background:var(--surface);color:var(--muted);border:1px solid var(--border);border-radius:6px;padding:6px 12px;margin:0 6px 6px 0;cursor:pointer}
.fbtn.on{background:var(--accent);color:var(--accent-on);border-color:var(--accent);font-weight:700}
.kv td:first-child{width:200px;color:var(--muted)}
.tabs{display:flex;gap:8px;border-bottom:1px solid var(--border);margin:18px 0 4px}
.tab{padding:10px 18px;cursor:pointer;border:1px solid transparent;border-bottom:none;border-radius:8px 8px 0 0;color:var(--muted);font-weight:700}
.tab.on{background:var(--surface);border-color:var(--border);color:var(--accent)}
.tabpane{display:none}.tabpane.on{display:block}
.sub{color:var(--muted)}
a{color:var(--accent)}
footer{margin-top:40px;padding-top:16px;border-top:1px solid var(--border);
color:var(--muted);font-size:12px;letter-spacing:.04em;display:flex;gap:10px;align-items:center;flex-wrap:wrap}
footer .dot{color:var(--twt-teal-600)}
.score{display:flex;align-items:center;gap:18px;background:var(--surface);border:1px solid var(--border);
border-radius:12px;padding:16px 22px;margin:16px 0}
.score .num{font-size:46px;font-weight:800;line-height:1}
.score .grade{font-size:22px;font-weight:800;padding:2px 14px;border-radius:8px}
.score .desc{color:var(--muted);font-size:13px}
.g-A,.g-B{background:var(--twt-success);color:var(--twt-navy-900)}
.g-C{background:var(--twt-warning);color:var(--twt-navy-900)}
.g-D,.g-F{background:var(--twt-error);color:var(--twt-navy-900)}
.chart{margin:6px 12px}
.bar-row{display:flex;align-items:center;gap:8px;font:11px/1.4 var(--twt-font-code);margin:1px 0}
.bar-row .lbl{width:120px;text-align:right;color:var(--muted);flex:none}
.bar-row .track{flex:1;background:var(--surface-2);border-radius:3px;overflow:hidden}
.bar-row .fill{height:13px;background:var(--accent);border-radius:3px}
.bar-row .cnt{width:64px;color:var(--muted);flex:none}
.flamewrap{border:1px solid var(--border);border-radius:8px;background:var(--surface);padding:10px;overflow:hidden}
.flamebar{display:flex;gap:12px;align-items:center;margin-bottom:8px;font-size:12px;color:var(--muted)}
.flamebar button{background:var(--surface);color:var(--text);border:1px solid var(--border);
border-radius:6px;padding:4px 12px;cursor:pointer;font:600 12px var(--twt-font-ui)}
.flamebar button:hover{border-color:var(--accent);color:var(--accent)}
#flame text{font:10px var(--twt-font-code);fill:var(--twt-navy-900);pointer-events:none}
#flame rect{stroke:var(--bg);stroke-width:0.5;cursor:pointer}
"""

JS = """
document.querySelectorAll('.tab').forEach(t=>t.addEventListener('click',()=>{
 document.querySelectorAll('.tab').forEach(x=>x.classList.remove('on'));
 document.querySelectorAll('.tabpane').forEach(x=>x.classList.remove('on'));
 t.classList.add('on');document.getElementById(t.dataset.p).classList.add('on');}));
const q=document.getElementById('filter');const btns=document.querySelectorAll('.fbtn');let st='';
function apply(){const f=(q.value||'').toLowerCase();document.querySelectorAll('details.tool').forEach(d=>{
 const okN=d.dataset.name.includes(f);const okS=!st||d.dataset.status===st;
 d.style.display=(okN&&okS)?'':'none';});}
if(q)q.addEventListener('input',apply);
btns.forEach(b=>b.addEventListener('click',()=>{st=(st===b.dataset.s)?'':b.dataset.s;
 btns.forEach(x=>x.classList.toggle('on',x.dataset.s===st));apply();}));
// theme toggle (persisted in localStorage; default dark)
(function(){var KEY='twt-theme',root=document.documentElement,b=document.getElementById('themebtn');
 function lbl(){return root.getAttribute('data-twt-theme')==='light'?'\\u263E  Dark mode':'\\u2600  Light mode';}
 if(!b)return; b.textContent=lbl();
 b.addEventListener('click',function(){
  if(root.getAttribute('data-twt-theme')==='light'){root.removeAttribute('data-twt-theme');
   try{localStorage.setItem(KEY,'dark');}catch(e){}}
  else{root.setAttribute('data-twt-theme','light');try{localStorage.setItem(KEY,'light');}catch(e){}}
  b.textContent=lbl();});})();
// interactive flame graph: click a frame to zoom, button to reset
(function(){var svg=document.getElementById('flame');if(!svg)return;
 var W=1200,cells=Array.prototype.slice.call(svg.querySelectorAll('g.cell'));
 var info=document.getElementById('flameinfo');var fx=0,fw=1;
 function render(){cells.forEach(function(c){
   var x0=+c.dataset.x,w0=+c.dataset.w;
   var sx=(x0-fx)/fw*W, sw=w0/fw*W;
   var r=c.querySelector('rect'),t=c.querySelector('text');
   if(x0+1e-9<fx||x0+w0-1e-9>fx+fw||sw<0.4){c.style.display='none';return;}
   c.style.display='';r.setAttribute('x',sx);r.setAttribute('width',Math.max(sw-0.5,0.4));
   t.setAttribute('x',sx+3);
   var chars=Math.floor((sw-6)/6);
   t.textContent=chars>=3?(c.dataset.name.length>chars?c.dataset.name.slice(0,chars-1)+'\\u2026':c.dataset.name):'';
 });}
 cells.forEach(function(c){
  c.addEventListener('click',function(){fx=+c.dataset.x;fw=+c.dataset.w||1;render();});
  c.addEventListener('mouseenter',function(){if(info)info.textContent=
    c.dataset.name+' \\u2014 '+c.dataset.val+' samples ('+(+c.dataset.pct).toFixed(1)+'%)';});
 });
 var rb=document.getElementById('flamereset');
 if(rb)rb.addEventListener('click',function(){fx=0;fw=1;render();});
 render();})();
"""


def esc(s):
    return html.escape(str(s))


# warm flame-graph palette; frame name -> stable color
def flame_color(name):
    h = 0
    for ch in name:
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    r = 205 + (h % 50)
    g = 70 + (h // 50 % 130)
    b = 30 + (h // 6500 % 45)
    return f"#{r:02x}{g:02x}{b:02x}"


def hist_svg(buckets, max_rows=18):
    """Render histogram buckets as labelled horizontal bars."""
    if not buckets:
        return ""
    rows = buckets[:max_rows]
    mx = max((c for _, c in rows), default=0) or 1
    out = ['<div class="chart">']
    for label, cnt in rows:
        pct = cnt / mx * 100
        out.append(
            f'<div class="bar-row"><span class="lbl">{esc(label)}</span>'
            f'<span class="track"><span class="fill" style="width:{pct:.1f}%">'
            f'</span></span><span class="cnt">{cnt}</span></div>')
    out.append("</div>")
    return "\n".join(out)


def render_flame_pane(folded):
    p = ['<div class="tabpane" id="pane-flame">']
    p.append("<h2>On-CPU flame graph</h2>"
             "<p class='sub'>Where the CPU spent its time during the run, "
             "sampled at 99 Hz with eBPF (<code>profile</code>). Width is "
             "proportional to on-CPU samples; click a frame to zoom in.</p>")
    root = parse_folded(folded or "")
    if root["value"] == 0:
        p.append("<p><span class='badge b-unsup'>NO_DATA</span> No on-CPU "
                 "samples captured (idle system or profiling unavailable on "
                 "this kernel).</p></div>")
        return "\n".join(p)

    rects, max_depth, total = flame_layout(root)
    W, ROW = 1200, 16
    height = (max_depth + 1) * ROW
    cells = []
    for r in rects:
        if r["w0"] * W < 0.4:
            continue
        x = r["x0"] * W
        y = height - (r["depth"] + 1) * ROW
        w = max(r["w0"] * W - 0.5, 0.4)
        pct = r["val"] / total * 100
        fill = "#3a506b" if r["depth"] == 0 else flame_color(r["name"])
        nm = esc(r["name"])
        cells.append(
            f'<g class="cell" data-x="{r["x0"]:.6f}" data-w="{r["w0"]:.6f}" '
            f'data-name="{nm}" data-val="{r["val"]}" data-pct="{pct:.4f}">'
            f'<rect x="{x:.2f}" y="{y}" width="{w:.2f}" height="{ROW - 1}" '
            f'fill="{fill}"><title>{nm} — {r["val"]} samples '
            f'({pct:.1f}%)</title></rect>'
            f'<text x="{x + 3:.2f}" y="{y + 11}"></text></g>')

    p.append('<div class="flamewrap">'
             '<div class="flamebar"><button id="flamereset" type="button">'
             'Reset zoom</button><span id="flameinfo">'
             f'all — {total} samples (100%)</span></div>'
             f'<svg id="flame" viewBox="0 0 {W} {height}" width="100%" '
             f'height="{height}" preserveAspectRatio="none">'
             + "".join(cells) + "</svg></div>")
    p.append(f"<p class='sub'>{len(rects)} unique frames across "
             f"{total} samples.</p></div>")
    return "\n".join(p)


def render_tool_pane(results, sysinfo, caps):
    counts = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    p = ['<div class="tabpane" id="pane-tools">']

    p.append('<div class="cards">')
    p.append(f'<div class="card"><div class="n">{len(results)}</div>'
             '<div class="l">total tools</div></div>')
    for status, (cls, desc) in STATUS_META.items():
        if counts.get(status):
            p.append(f'<div class="card"><div class="n">{counts[status]}</div>'
                     f'<div class="l"><span class="badge b-{cls}">{status}</span>'
                     f'<br>{desc}</div></div>')
    p.append("</div>")

    p.append("<h2>System</h2><table class='kv'>")
    for k, v in sysinfo.items():
        p.append(f"<tr><td>{esc(k)}</td><td>{esc(v)}</td></tr>")
    p.append("</table>")

    p.append("<h2>Kernel BPF capabilities</h2>")
    for title, text in caps.items():
        p.append(f"<details><summary><span class='name'>{esc(title)}</span>"
                 f"</summary><pre>{esc(text)}</pre></details>")

    p.append('<h2>Tool runs</h2><input id="filter" placeholder="filter by name...">')
    for status, (cls, _) in STATUS_META.items():
        if counts.get(status):
            p.append(f'<button class="fbtn" data-s="{status}">{status} '
                     f'({counts[status]})</button>')

    for cat, title in [("libbpf", "libbpf-tools (CO-RE, header-free)"),
                       ("bcc", "BCC tools (python, runtime-compiled)"),
                       ("bpftrace", "bpftrace one-liners")]:
        rows = [r for r in results if r["category"] == cat]
        if not rows:
            continue
        p.append(f"<h2>{esc(title)} — {len(rows)}</h2>")
        for r in sorted(rows, key=lambda r: r["name"]):
            cls = STATUS_META[r["status"]][0]
            body = ""
            if r.get("reason"):
                body += f"<pre class='sub'>excluded: {esc(r['reason'])}</pre>"
            if r.get("stdout"):
                body += f"<pre>{esc(r['stdout'])}</pre>"
            if r.get("stderr"):
                body += f"<pre style='color:#f0a8a8'>{esc(r['stderr'])}</pre>"
            if not body:
                body = "<pre>(no output)</pre>"
            p.append(
                f'<details class="tool" data-name="{esc(r["name"].lower())}" '
                f'data-status="{r["status"]}"><summary>'
                f'<span class="name">{esc(r["name"])}</span>'
                f'<span class="badge b-{cls}">{r["status"]}</span>'
                f'<span class="t">{r.get("elapsed", 0)}s</span></summary>'
                f'<div class="cmd">$ {esc(r["cmd"])}</div>{body}</details>')
    p.append("</div>")
    return "\n".join(p)


def render_perf_pane(perf):
    counts = {}
    for r in perf:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    p = ['<div class="tabpane" id="pane-perf">']
    p.append("<h2>eBPF performance verification</h2>"
             "<p class='sub'>Each Linux subsystem probed live with eBPF during "
             "the synthetic workload, with thresholds that flag critical "
             "problems.</p>")

    p.append('<div class="cards">')
    for status in PERF_STATUS:
        if counts.get(status):
            cls = PERF_META[status][0]
            p.append(f'<div class="card"><div class="n">{counts[status]}</div>'
                     f'<div class="l"><span class="badge b-{cls}">{status}</span>'
                     f'<br>{PERF_META[status][1]}</div></div>')
    p.append("</div>")

    order = {s: i for i, s in enumerate(PERF_STATUS)}
    p.append("<h3>Subsystem health checks</h3>")
    for r in sorted(perf, key=lambda r: (order[r["status"]], r["subsystem"])):
        cls = PERF_META[r["status"]][0]
        chart = hist_svg(parse_hist_buckets(r["output"] or ""))
        body = (f"<div class='cmd'>$ {esc(r['cmd'])}</div>{chart}"
                f"<pre>{esc(r['output']) or '(no output)'}</pre>")
        p.append(
            f'<details><summary>'
            f'<span class="name">{esc(r["subsystem"])} — {esc(r["label"])}</span>'
            f'<span class="badge b-{cls}">{r["status"]}</span>'
            f'<span class="t">{esc(r["metric"])}</span></summary>{body}</details>')

    p.append("<h3>All eBPF possibilities to find critical problems</h3>"
             "<p class='sub'>Reference matrix: the classes of critical problem "
             "in each subsystem and the eBPF probes that surface them.</p>")
    p.append("<table><tr><th>Subsystem</th><th>Critical problem</th>"
             "<th>eBPF probe(s)</th><th>Signal to watch</th></tr>")
    for subsystem, problem, tools, signal in DIAGNOSTIC_MATRIX:
        p.append(f"<tr><td>{esc(subsystem)}</td><td>{esc(problem)}</td>"
                 f"<td><code>{esc(tools)}</code></td><td>{esc(signal)}</td></tr>")
    p.append("</table></div>")
    return "\n".join(p)


def short_reason(r):
    """A one-line reason a tool didn't produce results, for the summary."""
    if r.get("reason"):
        return r["reason"]
    err = (r.get("stderr") or "").strip()
    for ln in err.splitlines():
        ln = ln.strip()
        if ln and "Traceback" not in ln:
            return ln[:160]
    return "see Tool runs tab for details"


def render_summary_pane(results, perf, score, grade, diffs):
    perf_problems = [r for r in perf if r["status"] in ("CRITICAL", "WARN")]
    failed = [r for r in results if r["status"] in
              ("FAIL_RUNTIME", "FAIL_COMPILE", "KILLED")]
    excluded = [r for r in results if r["status"] == "EXCLUDED"]
    unsupported = [r for r in results if r["status"] == "UNSUPPORTED"]
    crit = sum(1 for r in perf if r["status"] == "CRITICAL")
    warn = sum(1 for r in perf if r["status"] == "WARN")

    p = ['<div class="tabpane on" id="pane-summary">']
    p.append("<h2>Summary of problems</h2>"
             "<p class='sub'>Everything that needs attention, in one place: "
             "performance issues detected at runtime, plus eBPF tools that "
             "could not produce results in this environment and why.</p>")

    # Overall health score.
    desc = ("No problems detected — all subsystem checks healthy."
            if crit == 0 and warn == 0 and not failed else
            "Deductions for the findings below.")
    p.append(
        f'<div class="score"><div class="num">{score}<span '
        f'style="font-size:18px;color:var(--muted)">/100</span></div>'
        f'<div class="grade g-{grade}">{grade}</div>'
        f'<div><div style="font-weight:700">Health score</div>'
        f'<div class="desc">{desc}</div></div></div>')

    # Baseline regression/improvement diff, if a baseline was supplied.
    if diffs is not None:
        p.append("<h3>Change vs baseline</h3>")
        if diffs:
            p.append("<table><tr><th>Direction</th><th>Check</th>"
                     "<th>Was</th><th>Now</th></tr>")
            for label, old, new, kind in sorted(
                    diffs, key=lambda d: 0 if d[3] == "regressed" else 1):
                cls = "b-crit" if kind == "regressed" else "b-ok"
                arrow = "▲ regressed" if kind == "regressed" else "▼ improved"
                p.append(f'<tr><td><span class="badge {cls}">{arrow}</span></td>'
                         f'<td>{esc(label)}</td><td>{esc(old)}</td>'
                         f'<td>{esc(new)}</td></tr>')
            p.append("</table>")
        else:
            p.append("<p><span class='badge b-ok'>no change</span> Every "
                     "subsystem check matches the baseline.</p>")

    p.append('<div class="cards">')
    p.append(f'<div class="card"><div class="n">{crit}</div>'
             '<div class="l"><span class="badge b-crit">CRITICAL</span>'
             '<br>perf problems</div></div>')
    p.append(f'<div class="card"><div class="n">{warn}</div>'
             '<div class="l"><span class="badge b-warn">WARN</span>'
             '<br>perf problems</div></div>')
    p.append(f'<div class="card"><div class="n">{len(failed)}</div>'
             '<div class="l"><span class="badge b-fail">FAILED</span>'
             '<br>tools errored</div></div>')
    p.append(f'<div class="card"><div class="n">{len(unsupported)}</div>'
             '<div class="l"><span class="badge b-unsup">UNSUPPORTED</span>'
             '<br>kernel/feature missing</div></div>')
    p.append(f'<div class="card"><div class="n">{len(excluded)}</div>'
             '<div class="l"><span class="badge b-excl">EXCLUDED</span>'
             '<br>can\'t run here</div></div>')
    p.append("</div>")

    # 1. Performance problems detected at runtime.
    p.append("<h3>Performance problems detected</h3>")
    if perf_problems:
        order = {"CRITICAL": 0, "WARN": 1}
        p.append("<table><tr><th>Severity</th><th>Subsystem</th><th>Check</th>"
                 "<th>Finding</th></tr>")
        for r in sorted(perf_problems, key=lambda r: order[r["status"]]):
            cls = PERF_META[r["status"]][0]
            p.append(f'<tr><td><span class="badge b-{cls}">{r["status"]}</span>'
                     f'</td><td>{esc(r["subsystem"])}</td>'
                     f'<td>{esc(r["label"])}</td><td>{esc(r["metric"])}</td></tr>')
        p.append("</table>")
    else:
        p.append('<p><span class="badge b-ok">healthy</span> No CRITICAL or '
                 'WARN findings — every subsystem check was within thresholds.</p>')

    # 2. Tools that errored (should normally be none).
    if failed:
        p.append("<h3>Tools that errored</h3>")
        p.append("<table><tr><th>Status</th><th>Tool</th><th>Type</th>"
                 "<th>Reason</th></tr>")
        for r in sorted(failed, key=lambda r: r["name"]):
            cls = STATUS_META[r["status"]][0]
            p.append(f'<tr><td><span class="badge b-{cls}">{r["status"]}</span>'
                     f'</td><td>{esc(r["name"])}</td><td>{esc(r["category"])}</td>'
                     f'<td>{esc(short_reason(r))}</td></tr>')
        p.append("</table>")

    # 3. Coverage gaps: tools that can't run in this environment.
    p.append("<h3>Coverage gaps — tools that could not run here</h3>"
             "<p class='sub'>Not failures: these are environment limitations "
             "(missing kernel features, wrong arch, no matching runtime). On a "
             "native Linux host with the right targets, most of these work.</p>")
    gaps = [("UNSUPPORTED", r) for r in unsupported] + \
           [("EXCLUDED", r) for r in excluded]
    if gaps:
        p.append("<table><tr><th>Status</th><th>Tool</th><th>Type</th>"
                 "<th>Why</th></tr>")
        for status, r in sorted(gaps, key=lambda x: (x[0], x[1]["name"])):
            cls = STATUS_META[status][0]
            p.append(f'<tr><td><span class="badge b-{cls}">{status}</span></td>'
                     f'<td>{esc(r["name"])}</td><td>{esc(r["category"])}</td>'
                     f'<td>{esc(short_reason(r))}</td></tr>')
        p.append("</table>")
    else:
        p.append("<p>None — every tool ran.</p>")
    p.append("</div>")
    return "\n".join(p)


def render_html(results, perf, sysinfo, caps, started, duration,
                folded="", diffs=None):
    crit = sum(1 for r in perf if r["status"] == "CRITICAL")
    warn = sum(1 for r in perf if r["status"] == "WARN")
    score, grade = health_score(results, perf)
    banner = (f'<span class="badge b-crit">{crit} CRITICAL</span> '
              if crit else '<span class="badge b-ok">no critical problems</span> ')
    if warn:
        banner += f'<span class="badge b-warn">{warn} WARN</span>'
    banner += f' &middot; <span class="badge g-{grade}">health {score}/100 ({grade})</span>'

    head = f"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Linux eBPF Report — TobiasWorks Tech</title>
<script>(function(){{try{{if(localStorage.getItem('twt-theme')==='light')
document.documentElement.setAttribute('data-twt-theme','light');}}catch(e){{}}}})();</script>
<style>{CSS}</style></head>
<body><div class="wrap">
<header class="masthead">
<div class="brand">{LOGO_SVG}
<div><div class="wordmark">TOBIAS<span>WORKS</span> TECH</div>
<div class="tagline">Software Integration &amp; Technology</div></div>
<button id="themebtn" class="themebtn" type="button">Light mode</button></div>
<h1>Linux eBPF Report &amp; Performance Verification</h1>
<p class="sub">Generated {esc(started)} &middot; {len(results)} tools &middot;
{len(perf)} subsystem checks &middot; {duration}s window &middot; {banner}</p>
</header>
<div class="tabs">
<div class="tab on" data-p="pane-summary">Summary</div>
<div class="tab" data-p="pane-tools">Tool runs ({len(results)})</div>
<div class="tab" data-p="pane-perf">Performance verification ({len(perf)})</div>
<div class="tab" data-p="pane-flame">Flame graph</div>
</div>"""
    footer = ('<footer>tobiasworkstech <span class="dot">&middot;</span> '
              'Software Integration &amp; Technology '
              '<span class="dot">&middot;</span> '
              'github.com/tobiasworkstech</footer>')
    return (head + render_summary_pane(results, perf, score, grade, diffs)
            + render_tool_pane(results, sysinfo, caps)
            + render_perf_pane(perf) + render_flame_pane(folded) + footer
            + f'</div><script>{JS}</script></body></html>')


# ============================================================ main


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-d", "--duration", type=int, default=4,
                    help="trace window per tool in seconds (default 4)")
    ap.add_argument("-j", "--jobs", type=int, default=4,
                    help="tools to run in parallel (default 4)")
    ap.add_argument("-o", "--output", default="/scripts/ebpf_report.html")
    ap.add_argument("--only", help="regex: run only matching tool names")
    ap.add_argument("--perf-only", action="store_true",
                    help="skip the tool sweep, run only perf verification")
    ap.add_argument("--skip-perf", action="store_true",
                    help="skip perf verification, run only the tool sweep")
    ap.add_argument("--flame-seconds", type=int, default=5,
                    help="on-CPU flame graph capture window (0 to disable)")
    ap.add_argument("--baseline", metavar="JSON",
                    help="previous ebpf_report.json to diff perf results against")
    ap.add_argument("--fail-on", choices=["none", "warn", "critical"],
                    default="none",
                    help="exit nonzero if a problem at/above this severity is "
                         "found (for CI gating; default none)")
    args = ap.parse_args()

    if os.geteuid() != 0:
        ap.error("must run as root (eBPF needs CAP_BPF/CAP_SYS_ADMIN)")

    libbpf = libbpf_tool_paths()
    started = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sysinfo = system_info()
    caps = capability_dump()

    # Start the workload first: it owns the victim process whose PID feeds the
    # PID/USDT-targeted tools, so discovery must run after it's up.
    wl = Workload()
    wl.start()
    ctx = resolve_ctx(wl.victim_pid)
    tools = discover_tools(libbpf, ctx)
    if args.only:
        tools = [t for t in tools if re.search(args.only, t[1])]

    t0 = time.monotonic()
    results, perf = [], []
    try:
        if not args.perf_only:
            runnable = [t for t in tools if t[3] is None]
            for cat, name, _argv, reason in (t for t in tools if t[3]):
                results.append({"category": cat, "name": name,
                                "cmd": "(excluded)", "status": "EXCLUDED",
                                "reason": reason, "elapsed": 0,
                                "stdout": "", "stderr": ""})
            order = {"libbpf": 0, "bpftrace": 1, "bcc": 2}
            runnable.sort(key=lambda t: order[t[0]])
            print(f"[*] {len(runnable)} tools to run "
                  f"({len(tools) - len(runnable)} excluded); "
                  f"{args.duration}s window, {args.jobs} jobs")
            done = 0
            with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
                futs = {pool.submit(run_tool, c, n, a, args.duration): n
                        for c, n, a, _ in runnable}
                for fut in concurrent.futures.as_completed(futs):
                    r = fut.result()
                    results.append(r)
                    done += 1
                    print(f"[{done}/{len(runnable)}] {r['name']:<24} "
                          f"{r['status']:<13} {r['elapsed']}s", flush=True)

        if not args.skip_perf:
            checks = build_perf_checks(libbpf)
            print(f"[*] performance verification: {len(checks)} subsystem checks")
            perf = run_perf_checks(checks)

        folded = ""
        if args.flame_seconds > 0:
            print(f"[*] capturing on-CPU flame graph ({args.flame_seconds}s)")
            folded = capture_flamegraph(args.flame_seconds)
    finally:
        wl.shutdown()

    diffs = baseline_diff(perf, args.baseline) if (args.baseline and perf) else None
    if args.baseline and diffs is None:
        print(f"[!] could not read baseline {args.baseline}; skipping diff")

    score, grade = health_score(results, perf)
    html_text = render_html(results, perf, sysinfo, caps, started,
                            args.duration, folded=folded, diffs=diffs)
    with open(args.output, "w") as f:
        f.write(html_text)
    with open(os.path.splitext(args.output)[0] + ".json", "w") as f:
        json.dump({"generated": started, "system": sysinfo, "score": score,
                   "grade": grade, "results": results, "perf": perf,
                   "flamegraph": folded}, f, indent=2)

    tc = {}
    for r in results:
        tc[r["status"]] = tc.get(r["status"], 0) + 1
    pc = {}
    for r in perf:
        pc[r["status"]] = pc.get(r["status"], 0) + 1
    print(f"\n[*] finished in {time.monotonic() - t0:.0f}s")
    if results:
        print("[*] tools: " + ", ".join(f"{k}={v}" for k, v in sorted(tc.items())))
    if perf:
        print("[*] perf:  " + ", ".join(f"{k}={v}" for k, v in sorted(pc.items())))
    print(f"[*] health: {score}/100 ({grade})")
    print(f"[*] report: {args.output}")

    crit = pc.get("CRITICAL", 0)
    warn = pc.get("WARN", 0)
    if args.fail_on == "critical" and crit:
        return 2
    if args.fail_on == "warn" and (crit or warn):
        return 2
    return 0


if __name__ == "__main__":
    import sys
    sys.exit(main())
