#include "kernel/types.h"
#include "kernel/stat.h"
#include "kernel/fcntl.h"
#include "user/user.h"

int
main(void)
{
  char path[] = "ktrace-demo.txt";
  char message[] = "KernelTrace real syscall workload\n";
  char buffer[64];
  int fd;
  int i;

  printf("\n[DEMO] Separate process started. PID: %d\n", getpid());

  for (i = 0; i < 8; i++) {
    fd = open(path, O_CREATE | O_WRONLY);
    if (fd >= 0) {
      write(fd, message, sizeof(message) - 1);
      close(fd);
    }

    fd = open(path, O_RDONLY);
    if (fd >= 0) {
      read(fd, buffer, sizeof(buffer));
      close(fd);
    }

    if (i % 2 == 1)
      unlink(path);

    pause(5);
  }

  printf("[DEMO] Workload completed.\n");
  exit(0);
}
