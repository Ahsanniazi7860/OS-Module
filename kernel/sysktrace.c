#include "types.h"
#include "riscv.h"
#include "defs.h"
#include "ktrace.h"

uint64
sys_ktrace_ctl(void)
{
  int command;
  argint(0, &command);
  return ktrace_control(command);
}

uint64
sys_ktrace_events(void)
{
  uint64 address;
  int max;
  argaddr(0, &address);
  argint(1, &max);
  return ktrace_copy_events(address, max);
}

uint64
sys_ktrace_stats(void)
{
  uint64 address;
  argaddr(0, &address);
  return ktrace_copy_stats(address);
}

uint64
sys_ktrace_procs(void)
{
  uint64 address;
  int max;
  argaddr(0, &address);
  argint(1, &max);
  return proc_ktrace_snapshot(address, max);
}
