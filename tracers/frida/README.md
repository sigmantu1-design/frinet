# Frida tracer

Traces a function of a live process with Frida's Stalker, until it returns. The per-instruction work
is done in a CModule (`common.c` plus `x64.c`, `x86.c` or `arm64.c`), the agent (`agent.js`) starts and stops
Stalker, `tracer.py` writes the trace files in `traces/`.

```bash
pip install frida frida-tools
python3 tracer.py -t ls -s 'ls!0x4c00' -f /bin/ls     # spawn
python3 tracer.py -t libfoo.so -s foo_init -p 1234     # attach
python3 tracer.py --child target.exe -t target.exe -s 'target.exe!0x1000' -f launcher.exe   # child
frinet index traces/ls_<timestamp>_<tid>_0.trace ls.db
```

| Option                   | Description                                                        |
| ------------------------ | ------------------------------------------------------------------ |
| `--start START`          | `symbol`, `module!symbol`, `module!0xoffset` or `0xabsolute`       |
| `--end END`              | End the trace when the instruction `END` is reached (same forms as `--start`) instead of at the return of the start function. `END` must be in a traced module, it is not traced itself |
| `--traced-module MODULE` | Only trace this module, repeat for several (default: every module) |
| `--multi-run`            | Trace every call (one file per call) instead of only the first one |
| `--no-mem`               | Do not record the memory accesses: smaller traces and indexes (15-30% in tests), the registers and the instruction path are kept, the memory views stay empty |
| `--child NAME`           | Trace the process `NAME` that the target starts (a launcher, an IDE runner, a service host), caught suspended before it runs. The target itself is not traced |
| `--cwd DIR`              | Working directory of the spawned process (`-f`)                    |

Plus the usual Frida target options (`-f`, `-p`, `-n`, `-U`, `-D`...). Arguments for the spawned
program go after `--`: `-f /bin/sh -- -c "..."`.

## Limitations

- The first instructions of the start function are not traced: `Interceptor` relocates them into a
  trampoline (16 bytes on arm64). Their effect shows in the registers of the first step.
- x64: the `xmm` registers are not recorded, and the memory accesses of a few instructions are
  approximated (see the `TODO`s in `x64.c`).
- x86 (32-bit): same as x64, and the accesses through a segment register (`fs:` on Windows,
  `gs:` on Linux) are not recorded (see the `TODO`s in `x86.c`).
