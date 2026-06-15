#!/usr/bin/env python3
"""Trace process execution (execve) with PID, parent PID and the exec'd file.

Uses only the syscall tracepoint args and BPF helpers — no kernel struct
reads — so it works even when the headers BCC compiles against don't match
the running kernel (e.g. Docker Desktop's LinuxKit VM). PPID is resolved
from /proc in userspace.
"""
from bcc import BPF

prog = """
struct event_t {
    u32 pid;
    char comm[16];
    char filename[256];
};
BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_execve) {
    struct event_t event = {};
    event.pid = bpf_get_current_pid_tgid() >> 32;
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    bpf_probe_read_user_str(&event.filename, sizeof(event.filename),
                            args->filename);
    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
"""

b = BPF(text=prog)


def ppid_of(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            # field 4 of /proc/pid/stat, after the parenthesised comm
            return int(f.read().rsplit(")", 1)[1].split()[1])
    except (FileNotFoundError, ProcessLookupError, IndexError, ValueError):
        return "-"


def handle(cpu, data, size):
    e = b["events"].event(data)
    comm = e.comm.decode(errors="replace")
    filename = e.filename.decode(errors="replace")
    print(f"{e.pid:<8} {ppid_of(e.pid):<8} {comm:<16} {filename}", flush=True)


b["events"].open_perf_buffer(handle)
print(f"{'PID':<8} {'PPID':<8} {'COMM':<16} FILENAME", flush=True)
print("Tracing execve()... Ctrl-C to exit", flush=True)
try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    pass
