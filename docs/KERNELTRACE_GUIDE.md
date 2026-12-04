# KernelTrace v1.1


## KernelTrace v1.1 — Monitoring Guide

### Build and launch

Run these commands in the GitHub Codespaces terminal:

```bash
make doctor
make qemu
```

At the xv6 `$` prompt, launch the interactive monitor:

```text
ktrace
```

### Live monitoring demonstration

At the `ktrace>` prompt:

```text
start
demo
processes
syscalls
audit
alerts
top
watch 10
```

The `demo` command launches a separate `ktracedemo` process. It performs actual file creation, reading, writing, closing and deletion operations.

### Search and filtering

```text
pid PID
process PROCESS_NAME
syscalls read
audit open
alerts HIGH
search TEXT
logs LOW
logs MEDIUM
```

Filters operate on records currently in the event buffer.

### Reports and exports

```text
report
report syscalls
report audit
report alerts
export csv
export txt
export syscalls
export audit
export alerts
```

Category exports create separate CSV files inside the xv6 filesystem.

### Monitoring controls

```text
start
pause
resume
status
stop
exit
```

### Data collection and limitations

- System-call events are stored in a 128-record circular kernel buffer.
- Older records are overwritten when the buffer becomes full; the overwritten count is tracked.
- Event timestamps are xv6 guest timer ticks, not calendar timestamps.
- Process memory is reported in bytes; CPU activity is represented by scheduler ticks.
- xv6 does not provide a user-account field, so USER is unavailable.
- File-path auditing is supported for instrumented operations such as open, unlink, link, mkdir, mknod, chdir and exec.
- xv6 has no rename syscall in this implementation.
- TXT and CSV exports persist in the xv6 filesystem.
- This module does not provide SQL storage, a browser dashboard, Linux eBPF monitoring, host CPU/RAM telemetry or network tracing.

### Detection rules

Repeated consecutive failed system calls generate alerts at three and five failures. File-operation burst detection uses per-process counts over a 100-tick guest window, with thresholds of 20, 40 and 60 operations. These are review alerts, not proof of malicious activity.

### Compile-time configuration

- Event buffer capacity: `KTRACE_MAX_EVENTS` in `kernel/ktrace.h`.
- File activity window and thresholds: `KTRACE_FILE_WINDOW_TICKS` and `KTRACE_FILE_*_LIMIT` in `kernel/ktrace.c`.
- Build the kernel and filesystem image again after changing these values.

## Additional v1.1 commands

- `demo` launches an independent syscall workload process.
- `reap` waits for and reaps a completed demo child.
- `pid PID` displays buffered records for one PID.
- `process NAME` displays buffered records for a process name.
- `syscalls NAME`, `audit OP` and `alerts LEVEL` filter event records.
- `report syscalls`, `report audit` and `report alerts` show category summaries.
- `export syscalls`, `export audit` and `export alerts` create separate CSV files.
