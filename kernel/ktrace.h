#ifndef KTRACE_H
#define KTRACE_H

/* KernelTrace interface shared by the xv6 kernel and its user command. */
#define KTRACE_VERSION "1.1"
#define KTRACE_MAX_EVENTS 128
#define KTRACE_PROC_NAME 16
#define KTRACE_EVENT_NAME 16
#define KTRACE_DETAIL 64

#define KTRACE_STOPPED 0
#define KTRACE_RUNNING 1
#define KTRACE_PAUSED  2

#define KTRACE_CTL_START  1
#define KTRACE_CTL_STOP   2
#define KTRACE_CTL_PAUSE  3
#define KTRACE_CTL_RESUME 4
#define KTRACE_CTL_CLEAR  5

#define KTRACE_EVENT_SYSCALL 1
#define KTRACE_EVENT_FILE    2
#define KTRACE_EVENT_ALERT   3
#define KTRACE_EVENT_INFO    4

#define KTRACE_SEV_NONE   0
#define KTRACE_SEV_LOW    1
#define KTRACE_SEV_MEDIUM 2
#define KTRACE_SEV_HIGH   3

struct ktrace_event {
  uint64 seq;
  uint64 tick;
  int pid;
  int syscall_id;
  int result;
  int kind;
  int severity;
  char process[KTRACE_PROC_NAME];
  char name[KTRACE_EVENT_NAME];
  char detail[KTRACE_DETAIL];
};

struct ktrace_stats {
  uint64 total_events;
  uint64 syscall_count;
  uint64 file_operations;
  uint64 dropped_events;
  uint64 failed_syscalls;
  uint64 alert_count;
  uint64 start_tick;
  uint64 end_tick;
  uint64 now_tick;
  uint64 elapsed_ticks;
  uint64 file_success;
  uint64 file_failed;
  int state;
  int buffered_events;
};

struct ktrace_process {
  int pid;
  int state;
  uint64 memory_bytes;
  uint64 cpu_ticks;
  char name[KTRACE_PROC_NAME];
};

#endif
