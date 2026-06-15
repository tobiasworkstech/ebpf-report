#!/usr/bin/env python3
"""Smoke test: prints a line every time any process calls clone()."""
from bcc import BPF

prog = """
int hello(void *ctx) {
    bpf_trace_printk("clone() called\\n");
    return 0;
}
"""

b = BPF(text=prog)
b.attach_kprobe(event=b.get_syscall_fnname("clone"), fn_name="hello")

print("Tracing clone()... Ctrl-C to exit")
try:
    b.trace_print()
except KeyboardInterrupt:
    pass
