#include "types.h"
#include "param.h"
#include "riscv.h"
#include "spinlock.h"
#include "proc.h"
#include "defs.h"
#include "ktrace.h"
#include "syscall.h"

#define KTRACE_FAIL_SLOTS 64

#define KTRACE_FILE_WINDOW_TICKS 100
#define KTRACE_FILE_LOW_LIMIT 20
#define KTRACE_FILE_MEDIUM_LIMIT 40
#define KTRACE_FILE_HIGH_LIMIT 60

static struct spinlock ktrace_lock;
static struct ktrace_event event_ring[KTRACE_MAX_EVENTS];
static int ring_next;
static int ring_count;
static uint64 next_sequence;
static struct ktrace_stats counters;
static int fail_pid[KTRACE_FAIL_SLOTS];
static int fail_streak[KTRACE_FAIL_SLOTS];

static int file_pid[KTRACE_FAIL_SLOTS];
static int file_count[KTRACE_FAIL_SLOTS];
static uint64 file_window_start[KTRACE_FAIL_SLOTS];
static int initialized;

extern struct spinlock tickslock;
extern uint ticks;

static uint64
current_ticks(void)
{
  uint now;
  acquire(&tickslock);
  now = ticks;
  release(&tickslock);
  return now;
}

void
ktrace_init(void)
{
  initlock(&ktrace_lock, "ktrace");
  acquire(&ktrace_lock);
  memset(event_ring, 0, sizeof(event_ring));
  memset(&counters, 0, sizeof(counters));
  memset(fail_pid, 0, sizeof(fail_pid));
  memset(fail_streak, 0, sizeof(fail_streak));
  memset(file_pid, 0, sizeof(file_pid));
  memset(file_count, 0, sizeof(file_count));
  memset(file_window_start, 0, sizeof(file_window_start));
  ring_next = 0;
  ring_count = 0;
  next_sequence = 0;
  counters.state = KTRACE_STOPPED;
  initialized = 1;
  release(&ktrace_lock);
}

static void
append_locked(int kind, int severity, int syscall_id, int result,
              int pid, char *process, char *name, char *detail, uint64 tick)
{
  struct ktrace_event *e = &event_ring[ring_next];

  memset(e, 0, sizeof(*e));
  e->seq = ++next_sequence;
  e->tick = tick;
  e->pid = pid;
  e->syscall_id = syscall_id;
  e->result = result;
  e->kind = kind;
  e->severity = severity;
  safestrcpy(e->process, process ? process : "?", sizeof(e->process));
  safestrcpy(e->name, name ? name : "unknown", sizeof(e->name));
  safestrcpy(e->detail, detail ? detail : "", sizeof(e->detail));

  ring_next = (ring_next + 1) % KTRACE_MAX_EVENTS;
  if (ring_count < KTRACE_MAX_EVENTS)
    ring_count++;
  else
    counters.dropped_events++;
  counters.total_events++;
}

int
ktrace_control(int command)
{
  uint64 now;
  struct proc *caller;
  if (!initialized)
    return -1;
  now = current_ticks();
  caller = myproc();
  acquire(&ktrace_lock);
  switch (command) {
  case KTRACE_CTL_START:
    memset(event_ring, 0, sizeof(event_ring));
    memset(&counters, 0, sizeof(counters));
    memset(fail_pid, 0, sizeof(fail_pid));
    memset(fail_streak, 0, sizeof(fail_streak));
  memset(file_pid, 0, sizeof(file_pid));
  memset(file_count, 0, sizeof(file_count));
  memset(file_window_start, 0, sizeof(file_window_start));
    ring_next = 0;
    ring_count = 0;
    next_sequence = 0;
    counters.start_tick = now;
    counters.state = KTRACE_RUNNING;
    append_locked(KTRACE_EVENT_INFO, KTRACE_SEV_NONE, 0, 0,
                  caller ? caller->pid : 0, caller ? caller->name : "kernel",
                  "SESSION_START", "monitoring started", now);
    break;
  case KTRACE_CTL_STOP:
    if (counters.state == KTRACE_STOPPED) {
      release(&ktrace_lock);
      return -1;
    }
    append_locked(KTRACE_EVENT_INFO, KTRACE_SEV_NONE, 0, 0,
                  caller ? caller->pid : 0, caller ? caller->name : "kernel",
                  "SESSION_STOP", "monitoring stopped", now);
    counters.end_tick = now;
    counters.state = KTRACE_STOPPED;
    break;
  case KTRACE_CTL_PAUSE:
    if (counters.state != KTRACE_RUNNING) {
      release(&ktrace_lock);
      return -1;
    }
    append_locked(KTRACE_EVENT_INFO, KTRACE_SEV_NONE, 0, 0,
                  caller ? caller->pid : 0, caller ? caller->name : "kernel",
                  "SESSION_PAUSE", "event collection paused", now);
    counters.state = KTRACE_PAUSED;
    break;
  case KTRACE_CTL_RESUME:
    if (counters.state != KTRACE_PAUSED) {
      release(&ktrace_lock);
      return -1;
    }
    counters.state = KTRACE_RUNNING;
    append_locked(KTRACE_EVENT_INFO, KTRACE_SEV_NONE, 0, 0,
                  caller ? caller->pid : 0, caller ? caller->name : "kernel",
                  "SESSION_RESUME", "event collection resumed", now);
    break;
  case KTRACE_CTL_CLEAR:
    memset(event_ring, 0, sizeof(event_ring));
    memset(fail_pid, 0, sizeof(fail_pid));
    memset(fail_streak, 0, sizeof(fail_streak));
  memset(file_pid, 0, sizeof(file_pid));
  memset(file_count, 0, sizeof(file_count));
  memset(file_window_start, 0, sizeof(file_window_start));
    ring_next = 0;
    ring_count = 0;
    next_sequence = 0;
    counters.total_events = 0;
    counters.syscall_count = 0;
    counters.file_operations = 0;
    counters.dropped_events = 0;
    counters.failed_syscalls = 0;
    counters.alert_count = 0;
    counters.file_success = 0;
    counters.file_failed = 0;
    break;
  default:
    release(&ktrace_lock);
    return -1;
  }
  release(&ktrace_lock);
  return 0;
}

static char *
syscall_label(int id)
{
  switch (id) {
  case SYS_fork: return "fork";
  case SYS_exit: return "exit";
  case SYS_wait: return "wait";
  case SYS_pipe: return "pipe";
  case SYS_read: return "read";
  case SYS_kill: return "kill";
  case SYS_exec: return "exec";
  case SYS_fstat: return "fstat";
  case SYS_chdir: return "chdir";
  case SYS_dup: return "dup";
  case SYS_getpid: return "getpid";
  case SYS_sbrk: return "sbrk";
  case SYS_pause: return "pause";
  case SYS_uptime: return "uptime";
  case SYS_open: return "open";
  case SYS_write: return "write";
  case SYS_mknod: return "mknod";
  case SYS_unlink: return "unlink";
  case SYS_link: return "link";
  case SYS_mkdir: return "mkdir";
  case SYS_close: return "close";
  case SYS_sync: return "sync";
  default: return "unknown";
  }
}

void
ktrace_record_syscall(int id, int result, int arg0, struct proc *p)
{
  uint64 now;
  int slot, streak;
  char detail[KTRACE_DETAIL];
  if (!initialized || p == 0 || strncmp(p->name, "ktrace", 7) == 0)
    return;
  now = current_ticks();
  detail[0] = 0;
  if (id == SYS_read || id == SYS_write || id == SYS_close || id == SYS_fstat || id == SYS_dup) {
    char reverse[12];
    int value = arg0, digits = 0, i;
    // xv6 does not retain a reverse pathname for file descriptors.
    // Recording the descriptor is accurate; a pathname is not available here.
    detail[0] = 'f'; detail[1] = 'd'; detail[2] = '=';
    if (value < 0) {
      detail[3] = '?'; detail[4] = 0;
    } else {
      if (value == 0) reverse[digits++] = '0';
      while (value > 0 && digits < sizeof(reverse)) {
        reverse[digits++] = '0' + (value % 10);
        value /= 10;
      }
      for (i = 0; i < digits; i++)
        detail[3 + i] = reverse[digits - i - 1];
      detail[3 + digits] = 0;
    }
  }
  acquire(&ktrace_lock);
  if (counters.state != KTRACE_RUNNING) {
    release(&ktrace_lock);
    return;
  }
  append_locked(KTRACE_EVENT_SYSCALL, result < 0 ? KTRACE_SEV_LOW : KTRACE_SEV_NONE,
                id, result, p->pid, p->name, syscall_label(id), detail, now);
  counters.syscall_count++;
  if (result < 0) {
    counters.failed_syscalls++;
    slot = p->pid % KTRACE_FAIL_SLOTS;
    if (fail_pid[slot] != p->pid) {
      fail_pid[slot] = p->pid;
      fail_streak[slot] = 0;
    }
    streak = ++fail_streak[slot];
    if (streak == 3 || streak == 5) {
      append_locked(KTRACE_EVENT_ALERT,
                    streak == 5 ? KTRACE_SEV_HIGH : KTRACE_SEV_MEDIUM,
                    id, result, p->pid, p->name,
                    streak == 5 ? "REPEATED_FAILURE" : "FAILURE_PATTERN",
                    streak == 5 ? "5 consecutive failed system calls" :
                                  "3 consecutive failed system calls",
                    now);
      counters.alert_count++;
    }
  } else {
    slot = p->pid % KTRACE_FAIL_SLOTS;
    if (fail_pid[slot] == p->pid)
      fail_streak[slot] = 0;
  }
  release(&ktrace_lock);
}

void
ktrace_record_file(int id, int result, char *operation, char *path)
{
  struct proc *p = myproc();
  uint64 now;
  int slot, burst, severity = 0;
  char *reason = 0;
  if (!initialized || p == 0 || strncmp(p->name, "ktrace", 7) == 0)
    return;
  now = current_ticks();
  acquire(&ktrace_lock);
  if (counters.state != KTRACE_RUNNING) {
    release(&ktrace_lock);
    return;
  }
  append_locked(KTRACE_EVENT_FILE, result < 0 ? KTRACE_SEV_LOW : KTRACE_SEV_NONE,
                id, result, p->pid, p->name, operation, path, now);
  counters.file_operations++;
  if (result < 0)
    counters.file_failed++;
  else
    counters.file_success++;

  // Per-process file-operation rate detection over guest timer ticks.
  slot = p->pid % KTRACE_FAIL_SLOTS;
  if (file_pid[slot] != p->pid ||
      now - file_window_start[slot] >= KTRACE_FILE_WINDOW_TICKS) {
    file_pid[slot] = p->pid;
    file_count[slot] = 0;
    file_window_start[slot] = now;
  }

  burst = ++file_count[slot];
  if (burst == KTRACE_FILE_LOW_LIMIT) {
    severity = KTRACE_SEV_LOW;
    reason = "20 file ops / 100 ticks; review context";
  } else if (burst == KTRACE_FILE_MEDIUM_LIMIT) {
    severity = KTRACE_SEV_MEDIUM;
    reason = "40 file ops / 100 ticks; review context";
  } else if (burst == KTRACE_FILE_HIGH_LIMIT) {
    severity = KTRACE_SEV_HIGH;
    reason = "60 file ops / 100 ticks; review context";
  }

  if (severity) {
    append_locked(KTRACE_EVENT_ALERT, severity, id, result,
                  p->pid, p->name, "FILE_BURST", reason, now);
    counters.alert_count++;
  }

  release(&ktrace_lock);
}

int
ktrace_copy_events(uint64 dst, int max)
{
  struct proc *p = myproc();
  int n, i, start;
  if (!initialized || max <= 0 || p == 0)
    return -1;
  if (max > KTRACE_MAX_EVENTS)
    max = KTRACE_MAX_EVENTS;
  acquire(&ktrace_lock);
  n = ring_count;
  if (n > max)
    n = max;
  start = (ring_next - n + KTRACE_MAX_EVENTS) % KTRACE_MAX_EVENTS;
  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &event_ring[(start + i) % KTRACE_MAX_EVENTS];
    if (copyout(p->pagetable, p->sz, dst + (uint64)i * sizeof(*e),
                (char *)e, sizeof(*e)) < 0) {
      release(&ktrace_lock);
      return -1;
    }
  }
  release(&ktrace_lock);
  return n;
}

int
ktrace_copy_stats(uint64 dst)
{
  struct proc *p = myproc();
  struct ktrace_stats snapshot;
  uint64 now;
  if (!initialized || p == 0)
    return -1;
  now = current_ticks();
  acquire(&ktrace_lock);
  snapshot = counters;
  snapshot.now_tick = now;
  snapshot.buffered_events = ring_count;
  if (snapshot.state == KTRACE_RUNNING || snapshot.state == KTRACE_PAUSED)
    snapshot.elapsed_ticks = now - snapshot.start_tick;
  else if (snapshot.end_tick >= snapshot.start_tick)
    snapshot.elapsed_ticks = snapshot.end_tick - snapshot.start_tick;
  release(&ktrace_lock);
  if (copyout(p->pagetable, p->sz, dst, (char *)&snapshot, sizeof(snapshot)) < 0)
    return -1;
  return 0;
}
