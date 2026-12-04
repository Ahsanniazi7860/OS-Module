#include "kernel/types.h"
#include "kernel/param.h"
#include "kernel/stat.h"
#include "kernel/fcntl.h"
#include "kernel/ktrace.h"
#include "kernel/syscall.h"
#include "user/user.h"

#define C_RESET "\033[0m"
#define C_GREEN "\033[32m"
#define C_YELLOW "\033[33m"
#define C_RED "\033[31m"
#define C_CYAN "\033[36m"
#define C_BOLD "\033[1m"
#define LINE "-------------------------------------------------------------------------------"

static struct ktrace_event eventbuf[KTRACE_MAX_EVENTS];
static struct ktrace_process procbuf[NPROC];
static struct ktrace_stats stats;
static char top_names[KTRACE_MAX_EVENTS][KTRACE_PROC_NAME];

static int
same(char *a, char *b)
{
  return strcmp(a, b) == 0;
}

static int
contains(char *text, char *needle)
{
  int i, j;
  if (needle[0] == 0)
    return 1;
  for (i = 0; text[i]; i++) {
    for (j = 0; needle[j] && text[i + j] == needle[j]; j++)
      ;
    if (needle[j] == 0)
      return 1;
  }
  return 0;
}

static void
field(char *s, int width)
{
  int i = 0;
  while (s[i] && i < width) {
    write(1, &s[i], 1);
    i++;
  }
  while (i++ < width)
    write(1, " ", 1);
}

static void
number_string(uint64 value, char *out)
{
  char reverse[24];
  int n = 0, i;
  if (value == 0) reverse[n++] = '0';
  while (value > 0 && n < (int)sizeof(reverse)) {
    reverse[n++] = '0' + (value % 10);
    value /= 10;
  }
  for (i = 0; i < n; i++) out[i] = reverse[n - i - 1];
  out[n] = 0;
}

static void
field_num(uint64 value, int width)
{
  char number[24];
  number_string(value, number);
  field(number, width);
}

static void
print_bar(int value, int maximum)
{
  int width, i;
  if (maximum <= 0) maximum = 1;
  width = value * 32 / maximum;
  if (width > 32) width = 32;
  for (i = 0; i < width; i++) write(1, "#", 1);
}

static char *
syscall_name(int id)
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

static char *
state_name(int state)
{
  switch (state) {
  case KTRACE_RUNNING: return "RUNNING";
  case KTRACE_PAUSED: return "PAUSED";
  default: return "STOPPED";
  }
}

static char *
proc_state_name(int state)
{
  switch (state) {
  case 1: return "used";
  case 2: return "sleep";
  case 3: return "runnable";
  case 4: return "running";
  case 5: return "zombie";
  default: return "unknown";
  }
}

static char *
level_name(struct ktrace_event *e)
{
  if (e->kind == KTRACE_EVENT_INFO)
    return "INFO";
  if (e->kind == KTRACE_EVENT_ALERT) {
    if (e->severity >= KTRACE_SEV_HIGH) return "HIGH";
    if (e->severity >= KTRACE_SEV_MEDIUM) return "MEDIUM";
    return "LOW";
  }
  if (e->result < 0)
    return e->kind == KTRACE_EVENT_FILE ? "WARNING" : "ERROR";
  if (e->kind == KTRACE_EVENT_FILE)
    return "SUCCESS";
  return "DEBUG";
}

static char *
level_color(struct ktrace_event *e)
{
  if ((e->kind == KTRACE_EVENT_ALERT && e->severity >= KTRACE_SEV_HIGH) ||
      (e->result < 0 && e->kind == KTRACE_EVENT_SYSCALL))
    return C_RED;
  if (e->result < 0 || e->severity >= KTRACE_SEV_MEDIUM)
    return C_YELLOW;
  if (e->kind == KTRACE_EVENT_FILE)
    return C_GREEN;
  return C_CYAN;
}

static int
load_events(void)
{
  int n = ktrace_events(eventbuf, KTRACE_MAX_EVENTS);
  if (n < 0) {
    printf(C_RED "[ERROR] Could not read KernelTrace event buffer.\n" C_RESET);
    return 0;
  }
  return n;
}

static int
load_stats(void)
{
  if (ktrace_stats(&stats) < 0) {
    printf(C_RED "[ERROR] Could not read KernelTrace statistics.\n" C_RESET);
    return -1;
  }
  return 0;
}

static void
banner(void)
{
  printf("\n" C_CYAN C_BOLD);
  printf("  _  __                     _ _____              \n");
  printf(" | |/ /___ _ __ _ __   ___| |_   _| __ __ _  ___\n");
  printf(" | ' // _ \\ '__| '_ \\ / _ \\ | | || '__/ _` |/ __|\n");
  printf(" | . \\  __/ |  | | | |  __/ | | || | | (_| | (__\n");
  printf(" |_|\\_\\___|_|  |_| |_|\\___|_| |_||_|  \\__,_|\\___|\n");
  printf(C_RESET "  KernelTrace v%s | Real-Time System Call Monitoring & Auditing\n", KTRACE_VERSION);
  printf("  xv6-RISC-V kernel instrumentation | Circular buffer: %d events\n\n",
         KTRACE_MAX_EVENTS);
}

static void
print_status(void)
{
  if (load_stats() < 0)
    return;
  printf("\n" C_BOLD "KERNELTRACE STATUS" C_RESET "\n");
  printf("  State             : ");
  if (stats.state == KTRACE_RUNNING)
    printf(C_GREEN "%s" C_RESET "\n", state_name(stats.state));
  else if (stats.state == KTRACE_PAUSED)
    printf(C_YELLOW "%s" C_RESET "\n", state_name(stats.state));
  else
    printf("%s\n", state_name(stats.state));
  printf("  OS / Kernel       : xv6-RISC-V / KernelTrace %s\n", KTRACE_VERSION);
  printf("  Architecture      : RISC-V 64-bit\n");
  printf("  Guest hostname    : xv6\n");
  printf("  Environment       : xv6 guest kernel; host is isolated\n");
  printf("  Codespaces detect : unavailable from inside this guest\n");
  printf("  System calls      : %lu\n", stats.syscall_count);
  printf("  File audit events : %lu\n", stats.file_operations);
  printf("  File successes    : %lu\n", stats.file_success);
  printf("  File failures     : %lu\n", stats.file_failed);
  printf("  Failed calls      : %lu\n", stats.failed_syscalls);
  printf("  Security alerts   : %lu\n", stats.alert_count);
  printf("  Buffered records  : %d / %d\n", stats.buffered_events, KTRACE_MAX_EVENTS);
  printf("  Overwritten       : %lu\n", stats.dropped_events);
  printf("  Session duration : %lu ticks (~%lu seconds at xv6's nominal 10 Hz)\n",
         stats.elapsed_ticks, stats.elapsed_ticks / 10);
  printf("  Host CPU / RAM    : unavailable from xv6 guest\n");
  printf("  Network tracing   : unsupported (this xv6 tree has no network stack)\n\n");
}

static void
print_event_header(void)
{
  printf("\n");
  printf("SEQ    TICK    PID   PROCESS      TYPE       EVENT          RESULT  LEVEL    DETAILS\n");
  printf(LINE "\n");
}

static void
print_event(struct ktrace_event *e)
{
  char *type = "SYSCALL";
  char result[12];
  int r = e->result;
  int n = 0, i;
  if (e->kind == KTRACE_EVENT_FILE) type = "FILE";
  if (e->kind == KTRACE_EVENT_ALERT) type = "ALERT";
  if (e->kind == KTRACE_EVENT_INFO) type = "INFO";
  if (r < 0) {
    result[0] = '-'; result[1] = '1'; result[2] = 0;
  } else {
    if (r == 0) result[n++] = '0';
    else {
      char rev[12];
      while (r > 0 && n < 10) { rev[n++] = '0' + (r % 10); r /= 10; }
      for (i = 0; i < n; i++) result[i] = rev[n - i - 1];
    }
    result[n] = 0;
  }
  printf("%s", level_color(e));
  field_num(e->seq, 7);
  field_num(e->tick, 8);
  field_num(e->pid, 6);
  field(e->process, 13);
  field(type, 12);
  field(e->name, 16);
  field(result, 8);
  field(level_name(e), 9);
  field(e->detail, 24);
  printf(C_RESET "\n");
}

static void
show_events(int filter)
{
  int n = load_events(), i, shown = 0;
  print_event_header();
  for (i = 0; i < n; i++) {
    if (filter == KTRACE_EVENT_SYSCALL && eventbuf[i].kind != KTRACE_EVENT_SYSCALL)
      continue;
    if (filter == KTRACE_EVENT_FILE && eventbuf[i].kind != KTRACE_EVENT_FILE)
      continue;
    if (filter == KTRACE_EVENT_ALERT && eventbuf[i].kind != KTRACE_EVENT_ALERT)
      continue;
    print_event(&eventbuf[i]);
    shown++;
  }
  if (shown == 0)
    printf("  No matching records in the current buffer.\n");
  printf("\nDisplayed %d of %d buffered records.\n", shown, n);
}

static void
show_logs_level(char *level)
{
  int n = load_events(), i, shown = 0;
  print_event_header();
  for (i = 0; i < n; i++) {
    char *actual = level_name(&eventbuf[i]);
    if (same(level, "ALL") || same(level, "all") ||
        (same(level, "INFO") && same(actual, "INFO")) ||
        (same(level, "DEBUG") && same(actual, "DEBUG")) ||
        (same(level, "SUCCESS") && same(actual, "SUCCESS")) ||
        (same(level, "LOW") && same(actual, "LOW")) ||
        (same(level, "MEDIUM") && same(actual, "MEDIUM")) ||
        (same(level, "LOW") && same(actual, "LOW")) ||
        (same(level, "MEDIUM") && same(actual, "MEDIUM")) ||
        (same(level, "WARNING") && (same(actual, "WARNING") || same(actual, "LOW") || same(actual, "MEDIUM"))) ||
        (same(level, "ERROR") && same(actual, "ERROR")) ||
        (same(level, "HIGH") && same(actual, "HIGH"))) {
      print_event(&eventbuf[i]);
      shown++;
    }
  }
  if (shown == 0)
    printf("  No records matched log level '%s'.\n", level);
  printf("\nDisplayed %d matching records.\n", shown);
}

static void
show_processes(void)
{
  int n, i;

  n = ktrace_procs(procbuf, NPROC);
  if (n < 0) {
    printf(C_RED "[ERROR] Unable to obtain the process table.\n" C_RESET);
    return;
  }

  printf("\nLIVE XV6 PROCESS MONITORING TABLE\n");
  printf("PID   PROCESS        USER      CPU TICKS   MEMORY BYTES   PROCESS STATE\n");
  printf("-------------------------------------------------------------------------------\n");

  for (i = 0; i < n; i++) {
    field_num(procbuf[i].pid, 6);
    field(procbuf[i].name, 16);
    field("N/A", 10);
    field_num(procbuf[i].cpu_ticks, 12);
    field_num(procbuf[i].memory_bytes, 15);
    field(proc_state_name(procbuf[i].state), 14);
    printf("\n");
  }

  if (n == 0)
    printf("No active process records.\n");

  printf("\nCPU is shown as scheduler ticks; memory is in bytes.\n");
  printf("USER is N/A because this xv6 build has no user-account field.\n");
}


static void
show_top(void)
{
  int counts[32], used[32], i, j, k, best, n;
  int pids[KTRACE_MAX_EVENTS], pcnt[KTRACE_MAX_EVENTS], pused[KTRACE_MAX_EVENTS];
  int pnum = 0, max_count = 0;
  memset(counts, 0, sizeof(counts));
  memset(used, 0, sizeof(used));
  memset(pids, 0, sizeof(pids));
  memset(pcnt, 0, sizeof(pcnt));
  memset(pused, 0, sizeof(pused));
  memset(top_names, 0, sizeof(top_names));
  n = load_events();
  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &eventbuf[i];
    if (e->kind == KTRACE_EVENT_SYSCALL && e->syscall_id >= 0 && e->syscall_id < 32)
      counts[e->syscall_id]++;
    if (e->kind != KTRACE_EVENT_ALERT && e->kind != KTRACE_EVENT_INFO && e->pid > 0) {
      for (j = 0; j < pnum && pids[j] != e->pid; j++)
        ;
      if (j == pnum && pnum < KTRACE_MAX_EVENTS) {
        pids[pnum] = e->pid;
        for (k = 0; k < KTRACE_PROC_NAME - 1 && e->process[k]; k++)
          top_names[pnum][k] = e->process[k];
        top_names[pnum][k] = 0;
        pnum++;
      }
      if (j < KTRACE_MAX_EVENTS)
        pcnt[j]++;
    }
  }
  printf("\n" C_BOLD "TOP SYSTEM CALLS (BUFFERED WINDOW)" C_RESET "\n");
  printf("RANK  SYSTEM CALL     COUNT  FREQUENCY\n" LINE "\n");
  for (j = 1; j < 32; j++) if (counts[j] > max_count) max_count = counts[j];
  for (i = 0; i < 10; i++) {
    best = -1;
    for (j = 1; j < 32; j++)
      if (!used[j] && counts[j] > 0 && (best < 0 || counts[j] > counts[best]))
        best = j;
    if (best < 0) break;
    used[best] = 1;
    field_num(i + 1, 6); field(syscall_name(best), 16); field_num(counts[best], 7);
    print_bar(counts[best], max_count); printf("\n");
  }
  printf("\n" C_BOLD "TOP ACTIVE PROCESSES (BUFFERED WINDOW)" C_RESET "\n");
  printf("RANK  PID   PROCESS        EVENTS  ACTIVITY\n" LINE "\n");
  max_count = 0;
  for (j = 0; j < pnum; j++) if (pcnt[j] > max_count) max_count = pcnt[j];
  for (i = 0; i < 10; i++) {
    best = -1;
    for (j = 0; j < pnum; j++)
      if (!pused[j] && (best < 0 || pcnt[j] > pcnt[best]))
        best = j;
    if (best < 0 || pcnt[best] == 0) break;
    pused[best] = 1;
    field_num(i + 1, 6); field_num(pids[best], 6); field(top_names[best], 15);
    field_num(pcnt[best], 7); print_bar(pcnt[best], max_count); printf("\n");
  }
}

static void
show_summary(void)
{
  if (load_stats() < 0)
    return;
  printf("\n" C_BOLD "KERNELTRACE SESSION SUMMARY" C_RESET "\n");
  printf("  Status              : %s\n", state_name(stats.state));
  printf("  Total system calls  : %lu\n", stats.syscall_count);
  printf("  File audit events   : %lu\n", stats.file_operations);
  printf("  Failed system calls : %lu\n", stats.failed_syscalls);
  printf("  Security alerts     : %lu\n", stats.alert_count);
  printf("  File ops successful : %lu\n", stats.file_success);
  printf("  File ops failed     : %lu\n", stats.file_failed);
  printf("  Records buffered    : %d\n", stats.buffered_events);
  printf("  Records overwritten : %lu\n", stats.dropped_events);
  printf("  Duration            : %lu ticks (~%lu seconds)\n",
         stats.elapsed_ticks, stats.elapsed_ticks / 10);
  printf("  Wall-clock dates    : unavailable (xv6 timer ticks only)\n");
}

static void
csv_field(int fd, char *s)
{
  int i;
  write(fd, "\"", 1);
  for (i = 0; s[i]; i++) {
    if (s[i] == '"')
      write(fd, "\"", 1);
    write(fd, &s[i], 1);
  }
  write(fd, "\"", 1);
}

static int
export_file(char *format)
{
  int fd, n, i;
  char *filename;
  if (same(format, "txt"))
    filename = "ktrace.txt";
  else
    filename = "ktrace.csv";
  n = load_events();
  fd = open(filename, O_CREATE | O_WRONLY | O_TRUNC);
  if (fd < 0) {
    printf(C_RED "[ERROR] Could not create %s. Check xv6 filesystem space.\n" C_RESET,
           filename);
    return -1;
  }
  if (same(format, "txt")) {
    fprintf(fd, "KERNELTRACE SESSION REPORT\n");
    fprintf(fd, "Version: %s\nRecords: %d\n\n", KTRACE_VERSION, n);
    for (i = 0; i < n; i++) {
      struct ktrace_event *e = &eventbuf[i];
      fprintf(fd, "Event #%lu\n", e->seq);
      fprintf(fd, "  Tick: %lu | PID: %d | Process: %s\n",
              e->tick, e->pid, e->process);
      fprintf(fd, "  Type: %d | Event: %s | Result: %d\n",
              e->kind, e->name, e->result);
      fprintf(fd, "  Severity: %s\n  Details: %s\n\n",
              level_name(e), e->detail);
    }
  } else {
    fprintf(fd, "tick,pid,process,type,event,result,severity,detail\n");
    for (i = 0; i < n; i++) {
      struct ktrace_event *e = &eventbuf[i];
      fprintf(fd, "%lu,%d,", e->tick, e->pid);
      csv_field(fd, e->process); fprintf(fd, ",%d,", e->kind);
      csv_field(fd, e->name); fprintf(fd, ",%d,", e->result);
      csv_field(fd, level_name(e)); fprintf(fd, ",");
      csv_field(fd, e->detail); fprintf(fd, "\n");
    }
  }
  close(fd);
  printf(C_GREEN "[SUCCESS] Exported %d buffered records to %s.\n" C_RESET,
         n, filename);
  return 0;
}

static void
save_pending_records(void)
{
  export_file("csv");
  export_file("txt");
}

static void
show_alerts(void)
{
  int n = load_events(), i, count = 0;
  printf("\n" C_BOLD "SECURITY ALERT HISTORY" C_RESET "\n");
  print_event_header();
  for (i = 0; i < n; i++) {
    if (eventbuf[i].kind == KTRACE_EVENT_ALERT) {
      print_event(&eventbuf[i]);
      count++;
    }
  }
  if (count == 0)
    printf("No security alerts recorded in the current buffer.\n");
  printf("Alert entries shown: %d\n", count);
}

static void
show_detail(char *sequence_text)
{
  int n = load_events(), i, found = 0;
  uint64 target = (uint64)atoi(sequence_text);
  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &eventbuf[i];
    if (e->seq == target) {
      printf("\n" C_BOLD "DETAILED EVENT INSPECTION" C_RESET "\n");
      printf("  Sequence       : %lu\n", e->seq);
      printf("  Kernel tick    : %lu\n", e->tick);
      printf("  PID            : %d\n", e->pid);
      printf("  Process        : %s\n", e->process);
      printf("  Event kind     : %s\n", e->kind == KTRACE_EVENT_FILE ? "FILE" :
             e->kind == KTRACE_EVENT_ALERT ? "ALERT" :
             e->kind == KTRACE_EVENT_INFO ? "INFO" : "SYSCALL");
      printf("  Event name     : %s\n", e->name);
      printf("  Syscall ID     : %d\n", e->syscall_id);
      printf("  Syscall label  : %s\n", syscall_name(e->syscall_id));
      printf("  Return status  : %d\n", e->result);
      printf("  Severity       : %s\n", level_name(e));
      printf("  Details/path   : %s\n", e->detail[0] ? e->detail : "(no additional detail)");
      found = 1;
      break;
    }
  }
  if (!found)
    printf(C_YELLOW "[WARNING] Event sequence %lu is not in the current 128-record buffer.\n" C_RESET, target);
}

static void
show_events_after(char *tick_text)
{
  int n = load_events(), i, shown = 0;
  uint64 after = (uint64)atoi(tick_text);
  print_event_header();
  for (i = 0; i < n; i++) {
    if (eventbuf[i].tick >= after) {
      print_event(&eventbuf[i]);
      shown++;
    }
  }
  printf("\nDisplayed %d records at or after guest tick %lu.\n", shown, after);
}

static void
search_records(char *term)
{
  int n = load_events(), i, count = 0;
  char pidbuf[16], tickbuf[24];
  print_event_header();
  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &eventbuf[i];
    int v = e->pid, k = 0, j;
    if (v == 0) pidbuf[k++] = '0';
    while (v > 0 && k < 14) { pidbuf[k++] = '0' + (v % 10); v /= 10; }
    for (j = 0; j < k / 2; j++) {
      char c = pidbuf[j]; pidbuf[j] = pidbuf[k - j - 1]; pidbuf[k - j - 1] = c;
    }
    pidbuf[k] = 0;
    number_string(e->tick, tickbuf);
    if (contains(e->process, term) || contains(e->name, term) ||
        contains(e->detail, term) || contains(pidbuf, term) ||
        contains(tickbuf, term) || contains(level_name(e), term)) {
      print_event(e);
      count++;
    }
  }
  printf("\nSearch '%s': %d matching records. Use tick values for relative-time review.\n",
         term, count);
}

static void
show_health(void)
{
  if (load_stats() < 0)
    return;
  printf("\n" C_BOLD "SYSTEM HEALTH" C_RESET "\n");
  printf("  KernelTrace service : %s\n", state_name(stats.state));
  printf("  Event ring          : %s (%d/%d records)\n",
         stats.dropped_events ? "ROTATED / OVERWRITE ACTIVE" : "OK",
         stats.buffered_events, KTRACE_MAX_EVENTS);
  printf("  Lost old records   : %lu\n", stats.dropped_events);
  printf("  Database            : no SQL database; kernel ring + xv6 export files\n");
  printf("  Filesystem exports  : ktrace.csv / ktrace.txt when exported\n");
  printf("  Host monitoring     : outside guest scope\n");
}

static void
show_config(void)
{
  printf("\n" C_BOLD "MONITORING CONFIGURATION" C_RESET "\n");
  printf("  Kernel event buffer : %d records (fixed circular buffer)\n", KTRACE_MAX_EVENTS);
  printf("  Timer resolution    : xv6 ticks (nominally about 10 ticks/second)\n");
  printf("  Watch refresh       : default 10 ticks; use 'watch N' to change interval\n");
  printf("  Log levels          : INFO, DEBUG, SUCCESS, WARNING, ERROR, MEDIUM, HIGH\n");
  printf("  File rotation       : oldest in-memory records overwritten when full\n");
  printf("  Date/time filters   : wall-clock filter unavailable; timestamps are ticks\n");
  printf("  Rename tracking     : unsupported (no rename syscall in this xv6 tree)\n");
  printf("  Network tracing     : unsupported (no network subsystem in this xv6 tree)\n");
  printf("  Host CPU/RAM        : not visible from guest kernel\n");
}

static void
show_report(void)
{
  show_summary();
  show_top();
  show_health();
}

static void
show_help(void)
{
  printf("\n" C_BOLD "KERNELTRACE COMMANDS" C_RESET "\n");
  printf("  start       Start a fresh monitoring session\n");
  printf("  stop        Stop monitoring, export TXT/CSV and show final report\n");
  printf("  pause       Pause event collection\n");
  printf("  resume      Resume event collection\n");
  printf("  status      Show state, counters and environment limits\n");
  printf("  processes   Show actual xv6 process table, memory and CPU ticks\n");
  printf("  demo        Launch a separate real syscall workload process\n");
  printf("  reap        Reap a completed demo child process\n");
  printf("  pid PID     Show all buffered events for one process ID\n");
  printf("  process NAME Show buffered events for one process name\n");
  printf("  syscalls    Show buffered system-call records\n");
  printf("  audit       Show pathname-aware file operations\n");
  printf("  alerts      Show generated security alerts\n");
  printf("  syscalls NAME Filter syscall records by name\n");
  printf("  audit OP Filter file operations by name\n");
  printf("  alerts LEVEL Filter alerts by severity\n");
  printf("  logs [level] Show all logs or INFO/DEBUG/SUCCESS/LOW/MEDIUM/WARNING/ERROR/HIGH\n");
  printf("  top         Top 10 syscalls and active PIDs in buffered records\n");
  printf("  search TEXT Search PID, process, syscall, severity, tick or path\n");
  printf("  detail SEQ  Inspect one buffered event by its sequence number\n");
  printf("  page OFFSET LIMIT Browse buffered history in pages\n");
  printf("  range FIRST LAST Filter events by guest tick range\n");
  printf("  logs after TICK  Filter records by guest tick (no wall-clock RTC)\n");
  printf("  report      Generate a session summary and activity ranking\n");
  printf("  export csv|txt  Export current buffer into xv6 filesystem\n");
  printf("  export syscalls|alerts|audit Separate CSV files\n");
  printf("  watch [N]   Refresh counters, event table and process table (Ctrl-C to stop)\n");
  printf("  health      Show monitor, ring-buffer and export health\n");
  printf("  permissions Check guest tracing access and host diagnostic guidance\n");
  printf("  diagnostics Show monitoring backend diagnostics\n");
  printf("  config      Explain active tracing configuration and limitations\n");
  printf("  clear       Clear terminal only; does not erase KernelTrace records\n");
  printf("  system      Show guest OS/kernel architecture information\n");
  printf("  exit        Stop, save pending records and exit this command\n");
  printf("Shortcuts: p=pause, r=resume, s=status, q=exit\n\n");
  printf("First run: type ktrace at the xv6 $ prompt, then use commands at ktrace>\n");
  printf("Examples: start | status | top | search open | export csv | stop | exit\n");
}

static void
clear_screen(void)
{
  write(1, "\033[2J\033[H", 7);
}

static void
show_recent_kind(int kind, int limit, char *title)
{
  int n = load_events();
  int i, matched = 0, skip, shown = 0;

  if (n < 0)
    return;

  for (i = 0; i < n; i++)
    if (eventbuf[i].kind == kind)
      matched++;

  skip = matched > limit ? matched - limit : 0;

  printf("\n%s\n", title);
  print_event_header();

  for (i = 0; i < n; i++) {
    if (eventbuf[i].kind != kind)
      continue;
    if (skip > 0) {
      skip--;
      continue;
    }
    print_event(&eventbuf[i]);
    shown++;
  }

  if (shown == 0)
    printf("No records collected yet.\n");
}

static void
watch_dashboard(int interval)
{
  static char spinner[] = { '|', '/', '-', '\\' };
  int frame = 0;
  if (interval < 1 || interval > 1000) interval = 10;
  for (;;) {
    clear_screen();
    printf(C_BOLD "KERNELTRACE LIVE DASHBOARD" C_RESET "\n");
    if (load_stats() < 0)
      return;
    printf("State: %s | Calls: %lu | File ops: %lu | Failures: %lu | Alerts: %lu\n",
           state_name(stats.state), stats.syscall_count, stats.file_operations,
           stats.failed_syscalls, stats.alert_count);
    printf("Refresh: %c | Interval: %d guest ticks\n", spinner[frame % 4], interval);
    frame++;
    printf("Buffered: %d/%d | Overwritten: %lu | Session: %lu ticks\n",
           stats.buffered_events, KTRACE_MAX_EVENTS, stats.dropped_events,
           stats.elapsed_ticks);
    printf("\nRECENT SYSTEM CALL ACTIVITY\n");
    {
      int n = load_events();
      int first = n > 8 ? n - 8 : 0;
      int i;
      print_event_header();
      for (i = first; i < n; i++) print_event(&eventbuf[i]);
    }
    show_recent_kind(KTRACE_EVENT_FILE, 5, "RECENT FILE ACCESS AUDIT");
    show_recent_kind(KTRACE_EVENT_ALERT, 5, "RECENT SECURITY ALERTS");

    printf("\nDATA-DRIVEN SYSTEM CALL AND PROCESS DISTRIBUTION\n");
    show_top();
    show_processes();

    printf("\nLive polling active. Refresh interval: %d guest ticks.\n", interval);
    if (stats.state != KTRACE_RUNNING) {
      printf("\nCollection is not running; dashboard will continue refreshing.\n");
    }
    pause(interval);
  }
}

static void
show_pid_events(int pid)
{
  int n, i, shown = 0;
  if (pid <= 0) {
    printf("Usage: pid PROCESS_ID\n");
    return;
  }
  n = load_events();
  print_event_header();
  for (i = 0; i < n; i++) {
    if (eventbuf[i].pid == pid) {
      print_event(&eventbuf[i]);
      shown++;
    }
  }
  printf("\nPID %d: %d matching buffered events.\n", pid, shown);
}

static void
show_process_events(char *name)
{
  int n, i, shown = 0;
  if (name == 0 || name[0] == 0) {
    printf("Usage: process PROCESS_NAME\n");
    return;
  }
  n = load_events();
  print_event_header();
  for (i = 0; i < n; i++) {
    if (same(eventbuf[i].process, name)) {
      print_event(&eventbuf[i]);
      shown++;
    }
  }
  printf("\nProcess '%s': %d matching buffered events.\n", name, shown);
}


static void
print_syscall_table_row(struct ktrace_event *e)
{
  field_num(e->tick, 10);
  field_num(e->pid, 6);
  field(e->process, 13);
  field(e->name, 12);
  field(e->detail, 14);
  field(e->result < 0 ? "FAILED" : "SUCCESS", 10);
  field_num(e->result, 8);
  printf("\n");
}

static void
print_audit_table_row(struct ktrace_event *e)
{
  field_num(e->tick, 10);
  field_num(e->pid, 6);
  field(e->process, 13);
  field(e->detail, 27);
  field(e->name, 12);
  field(e->result < 0 ? "FAILED" : "SUCCESS", 10);
  field_num(e->result, 8);
  printf("\n");
}

static void
print_alert_table_row(struct ktrace_event *e)
{
  field_num(e->tick, 10);
  field_num(e->pid, 6);
  field(e->process, 13);
  field(e->name, 19);
  field(level_name(e), 10);
  field(e->detail, 34);
  printf("\n");
}

static void
show_kind_filter(int kind, int mode, char *value)
{
  int n = load_events();
  int i, shown = 0;

  if (kind == KTRACE_EVENT_SYSCALL) {
    printf("\nSYSTEM CALL MONITORING TABLE (GUEST TICKS)\n");
    printf("TICK      PID   PROCESS      SYSCALL     SAFE ARG/FD   STATUS    RESULT\n");
    printf("-------------------------------------------------------------------------------\n");
  } else if (kind == KTRACE_EVENT_FILE) {
    printf("\nFILE ACCESS AUDIT TABLE (GUEST TICKS)\n");
    printf("TICK      PID   PROCESS      FILE PATH                    OPERATION   STATUS    RESULT\n");
    printf("---------------------------------------------------------------------------------------\n");
  } else if (kind == KTRACE_EVENT_ALERT) {
    printf("\nSECURITY ALERTS TABLE (GUEST TICKS)\n");
    printf("TICK      PID   PROCESS      ACTIVITY           SEVERITY  DETECTION REASON\n");
    printf("---------------------------------------------------------------------------------------\n");
  } else {
    return;
  }

  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &eventbuf[i];

    if (e->kind != kind)
      continue;
    if (mode == 1 && !same(e->name, value))
      continue;
    if (mode == 2 && !same(level_name(e), value))
      continue;

    if (kind == KTRACE_EVENT_SYSCALL)
      print_syscall_table_row(e);
    else if (kind == KTRACE_EVENT_FILE)
      print_audit_table_row(e);
    else
      print_alert_table_row(e);

    shown++;
  }

  if (shown == 0)
    printf("No matching records in the current buffer.\n");

  printf("\nDisplayed %d of %d buffered records.\n", shown, n);
}



static int
export_filtered_records(char *kind)
{
  int fd, n, i, wanted, count = 0;
  char *filename;

  if (same(kind, "syscalls")) {
    wanted = KTRACE_EVENT_SYSCALL;
    filename = "ktrace-syscalls.csv";
  } else if (same(kind, "alerts")) {
    wanted = KTRACE_EVENT_ALERT;
    filename = "ktrace-alerts.csv";
  } else if (same(kind, "audit")) {
    wanted = KTRACE_EVENT_FILE;
    filename = "ktrace-audit.csv";
  } else {
    printf("Usage: export csv | txt | syscalls | alerts | audit\n");
    return -1;
  }

  n = load_events();
  if (n < 0)
    return -1;

  fd = open(filename, O_CREATE | O_WRONLY | O_TRUNC);
  if (fd < 0) {
    printf("[ERROR] Cannot create %s\n", filename);
    return -1;
  }

  fprintf(fd, "sequence,tick,pid,process,event,result,severity,details\n");

  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &eventbuf[i];
    if (e->kind != wanted)
      continue;

    fprintf(fd, "%lu,%lu,%d,", e->seq, e->tick, e->pid);
    csv_field(fd, e->process);
    fprintf(fd, ",");
    csv_field(fd, e->name);
    fprintf(fd, ",%d,", e->result);
    csv_field(fd, level_name(e));
    fprintf(fd, ",");
    csv_field(fd, e->detail);
    fprintf(fd, "\n");
    count++;
  }

  close(fd);
  printf("[SUCCESS] Exported %d records to %s\n", count, filename);
  return 0;
}

static void
show_category_report(char *kind)
{
  int n = load_events(), i, total = 0;
  int success = 0, failed = 0, low = 0, medium = 0, high = 0;
  int wanted;

  if (n < 0)
    return;

  if (same(kind, "syscalls"))
    wanted = KTRACE_EVENT_SYSCALL;
  else if (same(kind, "audit"))
    wanted = KTRACE_EVENT_FILE;
  else if (same(kind, "alerts"))
    wanted = KTRACE_EVENT_ALERT;
  else {
    printf("Usage: report syscalls | audit | alerts\n");
    return;
  }

  for (i = 0; i < n; i++) {
    struct ktrace_event *e = &eventbuf[i];
    if (e->kind != wanted)
      continue;
    total++;
    if (wanted != KTRACE_EVENT_ALERT) {
      if (e->result < 0)
        failed++;
      else
        success++;
    }

    if (same(level_name(e), "LOW")) low++;
    if (same(level_name(e), "MEDIUM")) medium++;
    if (same(level_name(e), "HIGH")) high++;
  }

  printf("\nKERNELTRACE %s REPORT\n", kind);
  printf("----------------------------------------\n");
  printf("Buffered records : %d\n", total);
  printf("Successful       : %d\n", success);
  printf("Failed           : %d\n", failed);
  printf("LOW severity     : %d\n", low);
  printf("MEDIUM severity  : %d\n", medium);
  printf("HIGH severity    : %d\n", high);
  printf("----------------------------------------\n");
  printf("Source: current KernelTrace event buffer\n");
}

static void
show_event_page(int offset, int limit)
{
  int n = load_events();
  int i, end;

  if (n < 0)
    return;
  if (offset < 0 || limit <= 0 || limit > 128) {
    printf("Usage: page OFFSET LIMIT (limit 1-128)\n");
    return;
  }
  if (offset >= n) {
    printf("No records on this page. Buffered records: %d\n", n);
    return;
  }

  end = offset + limit;
  if (end > n)
    end = n;

  printf("\nEVENT HISTORY PAGE\n");
  print_event_header();

  for (i = offset; i < end; i++)
    print_event(&eventbuf[i]);

  printf("\nShowing records %d-%d of %d buffered events.\n",
         offset + 1, end, n);
}

static void
show_tick_range(int first, int last)
{
  int n = load_events();
  int i, shown = 0;

  if (n < 0)
    return;
  if (first < 0 || last < first) {
    printf("Usage: range FIRST_TICK LAST_TICK\n");
    return;
  }

  printf("\nEVENTS FROM TICK %d TO %d\n", first, last);
  print_event_header();

  for (i = 0; i < n; i++) {
    if (eventbuf[i].tick >= (uint64)first &&
        eventbuf[i].tick <= (uint64)last) {
      print_event(&eventbuf[i]);
      shown++;
    }
  }

  printf("\nMatching records: %d of %d buffered events.\n", shown, n);
}

static int
run_command(int argc, char **argv)
{
  char *cmd;
  int i;
  if (argc <= 0)
    return 1;
  cmd = argv[0];
  if (same(cmd, "demo")) {
    int pid = fork();
    if (pid < 0) {
      printf("[ERROR] Could not start demo process.\n");
    } else if (pid == 0) {
      char *args[] = {"ktracedemo", 0};
      exec("ktracedemo", args);
      printf("[ERROR] Could not execute ktracedemo.\\n");
      exit(1);
    } else {
      printf("[SUCCESS] Demo workload started. PID: %d\\n", pid);
    }
    return 1;
  }
  if (same(cmd, "start")) {
    if (ktrace_ctl(KTRACE_CTL_START) < 0)
      printf(C_RED "[ERROR] Unable to start KernelTrace.\n" C_RESET);
    else
      printf(C_GREEN "[SUCCESS] KernelTrace monitoring started.\n" C_RESET);
  } else if (same(cmd, "stop")) {
    if (ktrace_ctl(KTRACE_CTL_STOP) < 0)
      printf(C_YELLOW "[WARNING] Monitoring is already stopped.\n" C_RESET);
    else {
      printf(C_GREEN "[SUCCESS] Monitoring stopped safely.\n" C_RESET);
      save_pending_records();
      show_report();
    }
  } else if (same(cmd, "pause") || same(cmd, "p")) {
    if (ktrace_ctl(KTRACE_CTL_PAUSE) < 0)
      printf(C_YELLOW "[WARNING] Monitoring is not running.\n" C_RESET);
    else
      printf(C_YELLOW "[WARNING] Event collection paused.\n" C_RESET);
  } else if (same(cmd, "resume") || same(cmd, "r")) {
    if (ktrace_ctl(KTRACE_CTL_RESUME) < 0)
      printf(C_YELLOW "[WARNING] Monitoring is not paused.\n" C_RESET);
    else
      printf(C_GREEN "[SUCCESS] Event collection resumed.\n" C_RESET);
  } else if (same(cmd, "status") || same(cmd, "s")) {
    print_status();
  } else if (same(cmd, "processes") || same(cmd, "ps")) {
    show_processes();
  } else if (same(cmd, "syscalls")) {
    if (argc > 1)
      show_kind_filter(KTRACE_EVENT_SYSCALL, 1, argv[1]);
    else
      show_kind_filter(KTRACE_EVENT_SYSCALL, 0, 0);
  } else if (same(cmd, "audit")) {
    if (argc > 1)
      show_kind_filter(KTRACE_EVENT_FILE, 1, argv[1]);
    else
      show_kind_filter(KTRACE_EVENT_FILE, 0, 0);
  } else if (same(cmd, "alerts")) {
    if (argc > 1 && same(argv[1], "all"))
      show_alerts();
    else if (argc > 1)
      show_kind_filter(KTRACE_EVENT_ALERT, 2, argv[1]);
    else
      show_kind_filter(KTRACE_EVENT_ALERT, 0, 0);
  } else if (same(cmd, "logs")) {
    if (argc > 2 && same(argv[1], "after")) show_events_after(argv[2]);
    else if (argc > 1) show_logs_level(argv[1]);
    else show_events(0);
  } else if (same(cmd, "top")) {
    show_top();
  } else if (same(cmd, "pid")) {
    if (argc > 1)
      show_pid_events(atoi(argv[1]));
    else
      printf("Usage: pid PROCESS_ID\n");
  } else if (same(cmd, "process")) {
    if (argc > 1)
      show_process_events(argv[1]);
    else
      printf("Usage: process PROCESS_NAME\n");
  } else if (same(cmd, "page")) {
    show_event_page(argc > 1 ? atoi(argv[1]) : 0,
                    argc > 2 ? atoi(argv[2]) : 20);
  } else if (same(cmd, "range")) {
    if (argc > 2)
      show_tick_range(atoi(argv[1]), atoi(argv[2]));
    else
      printf("Usage: range FIRST_TICK LAST_TICK\n");
  } else if (same(cmd, "detail")) {
    if (argc > 1) show_detail(argv[1]);
    else printf("Usage: ktrace detail EVENT_SEQUENCE\n");
  } else if (same(cmd, "search")) {
    static char term[64];
    int at = 0;
    term[0] = 0;
    for (i = 1; i < argc && at < 62; i++) {
      int j;
      if (i > 1) term[at++] = ' ';
      for (j = 0; argv[i][j] && at < 62; j++) term[at++] = argv[i][j];
    }
    term[at] = 0;
    if (term[0] == 0)
      printf("Usage: ktrace search TEXT\n");
    else
      search_records(term);
  } else if (same(cmd, "report")) {
    if (argc > 1)
      show_category_report(argv[1]);
    else
      show_report();
  } else if (same(cmd, "export")) {
    if (argc <= 1 || same(argv[1], "csv"))
      export_file("csv");
    else if (same(argv[1], "txt"))
      export_file("txt");
    else
      export_filtered_records(argv[1]);
  } else if (same(cmd, "watch")) {
    watch_dashboard(argc > 1 ? atoi(argv[1]) : 10);
  } else if (same(cmd, "health")) {
    show_health();
  } else if (same(cmd, "permissions")) {
    printf("Kernel tracing is built into the xv6 kernel; no user-space ptrace/eBPF privilege is required.\n");
    printf("This command cannot inspect host Linux capabilities from inside the guest. Run 'make doctor' on the Codespaces host.\n");
  } else if (same(cmd, "diagnostics")) {
    if (load_stats() == 0) {
      printf("Trace API: available | State: %s | Event records: %d\n",
             state_name(stats.state), stats.buffered_events);
      printf("A failed syscall is recorded with result -1. Host tracer, network stack and RTC are not part of this xv6 build.\n");
    }
  } else if (same(cmd, "config")) {
    show_config();
  } else if (same(cmd, "system")) {
    printf("OS: xv6-RISC-V | KernelTrace: %s | Architecture: RV64 | Hostname: xv6\n",
           KTRACE_VERSION);
    printf("Host OS, Codespaces/container identity and wall-clock time are not exposed to guest kernel.\n");
  } else if (same(cmd, "clear")) {
    clear_screen();
  } else if (same(cmd, "help") || same(cmd, "menu") || same(cmd, "--help")) {
    show_help();
  } else if (same(cmd, "exit") || same(cmd, "quit") || same(cmd, "q")) {
    if (load_stats() == 0 && stats.state != KTRACE_STOPPED)
      ktrace_ctl(KTRACE_CTL_STOP);
    save_pending_records();
    show_summary();
    printf("KernelTrace command exited.\n");
    return 0;
  } else {
    printf(C_YELLOW "[WARNING] Unknown command '%s'. Type 'help'.\n" C_RESET, cmd);
  }
  return 1;
}

static int
split(char *line, char **args, int max)
{
  int n = 0;
  while (*line && n < max) {
    while (*line == ' ' || *line == '\t' || *line == '\n' || *line == '\r')
      *line++ = 0;
    if (*line == 0)
      break;
    args[n++] = line;
    while (*line && *line != ' ' && *line != '\t' && *line != '\n' && *line != '\r')
      line++;
    if (*line)
      *line++ = 0;
  }
  return n;
}

static void
interactive(void)
{
  char line[96];
  char *args[10];
  int n, keep = 1;
  show_help();
  while (keep) {
    printf(C_CYAN "ktrace> " C_RESET);
    memset(line, 0, sizeof(line));
    if (gets(line, sizeof(line)) == 0)
      break;
    n = split(line, args, 10);
    if (n > 0)
      keep = run_command(n, args);
  }
}

int
main(int argc, char *argv[])
{
  banner();
  if (argc == 1) {
    interactive();
  } else {
    run_command(argc - 1, &argv[1]);
  }
  exit(0);
}
