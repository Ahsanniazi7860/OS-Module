#!/usr/bin/env bash
set -u

GREEN='\033[32m'
YELLOW='\033[33m'
RED='\033[31m'
CYAN='\033[36m'
RESET='\033[0m'

ok()   { printf "${GREEN}[OK]${RESET} %s\n" "$1"; }
warn() { printf "${YELLOW}[WARN]${RESET} %s\n" "$1"; }
fail() { printf "${RED}[MISSING]${RESET} %s\n" "$1"; }

printf "\n${CYAN}KernelTrace Host Environment Diagnostics${RESET}\n"
printf "%s\n" "----------------------------------------"
printf "Host OS       : %s\n" "$(uname -s 2>/dev/null || echo unknown)"
printf "Host kernel   : %s\n" "$(uname -r 2>/dev/null || echo unknown)"
printf "Architecture  : %s\n" "$(uname -m 2>/dev/null || echo unknown)"
printf "Hostname      : %s\n" "$(hostname 2>/dev/null || echo unknown)"

if [[ "${CODESPACES:-}" == "true" || -n "${GITHUB_CODESPACES_PORT_FORWARDING_DOMAIN:-}" ]]; then
  ok "GitHub Codespaces environment detected"
else
  warn "GitHub Codespaces environment variable not detected"
fi
if [[ -f /.dockerenv || -f /run/.containerenv || "$(cat /proc/1/cgroup 2>/dev/null)" == *docker* || "$(cat /proc/1/cgroup 2>/dev/null)" == *containerd* ]]; then
  ok "Container environment detected"
else
  warn "Container marker not detected"
fi

if command -v riscv64-unknown-elf-gcc >/dev/null 2>&1; then
  ok "RISC-V GCC: $(riscv64-unknown-elf-gcc --version | head -n 1)"
elif command -v riscv64-linux-gnu-gcc >/dev/null 2>&1; then
  ok "RISC-V Linux GCC: $(riscv64-linux-gnu-gcc --version | head -n 1)"
else
  fail "RISC-V cross compiler not found"
fi
if command -v qemu-system-riscv64 >/dev/null 2>&1; then
  ok "QEMU: $(qemu-system-riscv64 --version | head -n 1)"
else
  fail "qemu-system-riscv64 not found"
fi
for tool in make perl gcc; do
  if command -v "$tool" >/dev/null 2>&1; then ok "$tool available"; else fail "$tool not found"; fi
done

printf "\nMonitoring boundary:\n"
printf "  KernelTrace instruments system calls made inside the xv6-RISC-V guest.\n"
printf "  This guest monitor does not trace the Codespaces host or other containers.\n"
printf "  Host CPU/RAM, Linux eBPF/strace and host network telemetry are not claimed\n"
printf "  by the xv6 module. Use these diagnostics to check build/run prerequisites.\n\n"
