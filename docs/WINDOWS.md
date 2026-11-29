# Frinet on Windows: a beginner's guide

This guide is for the fork [sigmantu1-design/frinet](https://github.com/sigmantu1-design/frinet):
the original [synacktiv/frinet](https://github.com/synacktiv/frinet) **2.1.0** plus:

- a **Windows fix**: indexing a trace no longer fails with `os error 1224`
- tracer options **`--child`** (trace a process started by another one) and **`--cwd`**
- two windows in IDA: **Story** (what the traced function did, with links to the moments)
  and **Call graph** (flame chart + call graph)

The original README describes Frinet itself; this guide is about installing and using it on
Windows, step by step. The older fork (text `.tenet` traces) is kept on the
[`legacy-windows`](https://github.com/sigmantu1-design/frinet/tree/legacy-windows) branch.

## Contents

1. [What Frinet does](#1-what-frinet-does)
2. [Installation](#2-installation)
3. [Your first trace, step by step](#3-your-first-trace-step-by-step)
4. [How much to trace, and exceptions](#4-how-much-to-trace-and-exceptions)
5. [The windows in IDA](#5-the-windows-in-ida)
6. [Troubleshooting](#6-troubleshooting)
7. [Reference](#7-reference)

---

## 1. What Frinet does

Frinet records **everything a function does while it runs**: every instruction, every register
change and every memory read and write. In IDA you then move through that recording like a
video, forwards, backwards or to any moment, and see the program state at that moment.

```
your program --(Frida)--> tracer.py --> .trace --(IDA indexes it)--> .trace.db --> IDA windows
```

- **Tracer** (`tracers/frida/tracer.py`): hooks a function with [Frida](https://frida.re) and
  records it until it returns, into a `.trace` file.
- **`frinet` Python package**: indexes a `.trace` into a `.db` and reads it. IDA uses it.
- **IDA plugin** (`frontend/`): the windows. Opening a `.trace` in IDA indexes it on the way.

---

## 2. Installation

### 2.1 What you need

| Software | Version | Why |
|---|---|---|
| Windows | 10 or 11, 64-bit | |
| IDA Pro | **9.0 or newer** | the plugin |
| Python | **3.11 or newer, 64-bit**, from [python.org](https://www.python.org/downloads/windows/) | the Python **IDA uses** runs the plugin; any Python can run the tracer |
| Git | any | to download this fork |
| Rust ([rustup](https://rustup.rs)) **1.89+** and [Visual Studio Build Tools 2022](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with *Desktop development with C++* | | to build the `frinet` package **with the Windows fix** (see 2.3) |

### 2.2 Find the Python IDA uses

In IDA, in the Python bar of the **Output** window, type:

```python
import sys; print(sys.version); print(sys.prefix)
```

It must say **3.11 or newer**. If not, pick another Python with IDA's `idapyswitch.exe`
(in the IDA folder). `sys.prefix` is the folder of that Python: below, `<IDA python>` means
`<that folder>\python.exe`.

### 2.3 Install

```bat
git clone https://github.com/sigmantu1-design/frinet C:\tools\frinet
rustup update
"<IDA python>" -m pip install C:\tools\frinet
"<IDA python>" -m pip install frida frida-tools
```

The third line builds the `frinet` package from this fork, with the Windows indexing fix
(a few minutes the first time). `pip install frinet` from PyPI also installs, but its 2.1.0
**fails to index any trace on Windows** (`os error 1224`) until the fix is released upstream.

Then install the plugin. If you used the older fork before, move its plugin out of IDA's
plugins folder first (IDA would load both):

```bat
move "%APPDATA%\Hex-Rays\IDA Pro\plugins\frinet" "%APPDATA%\Hex-Rays\IDA Pro\frinet-old"
xcopy /E /I C:\tools\frinet\frontend "%APPDATA%\Hex-Rays\IDA Pro\plugins\frinet"
```

The folder must then hold `plugin.py`, `ida-plugin.json` and the `frinet_ida` folder
**directly**.

**Check:** start IDA, open any program: a **Frinet** menu appears in the menu bar, and
**File → Load file** has **Open Frinet trace or DB...**.

### 2.4 Antivirus and administrator rights

Frida **injects code into another process**: an antivirus may block it. If tracing fails with
access errors, add an exclusion for your Python and work folders. To trace a program that runs
as administrator, run the Command Prompt as administrator too.

---

## 3. Your first trace, step by step

The example records what Notepad does when you **save a file**.

### Step 1: find the function in IDA

1. Copy the program to a work folder, so that IDA can save its database there:
   `copy C:\Windows\System32\notepad.exe C:\work\`. You still **run** the original: IDA only
   needs the **exact same build**.
2. Open it in IDA. Let IDA load the **PDB symbols** if it offers to: you get real names
   (`SaveFile`) instead of `sub_...`.
3. Find your function, e.g. through an API it must use: **Imports** window → `WriteFile` → **X**
   (cross references). Here: `SaveFile` at `0x14000E5C8`.

### Step 2: the offset

The tracer wants the address **relative to the start of the module**:

```
offset = address in IDA - image base = 0x14000E5C8 - 0x140000000 = 0xE5C8
```

(The image base is shown at the top of the disassembly, or in Edit → Segments → Rebase
program..., press Cancel.) With PDB symbols, the tracer also accepts the name: `-s SaveFile`.

### Step 3: trace

```bat
python C:\tools\frinet\tracers\frida\tracer.py -t notepad.exe -s notepad.exe!0xE5C8 -f C:\Windows\System32\notepad.exe
```

| Part | Meaning |
|---|---|
| `-t notepad.exe` | follow only notepad's own code: Windows DLLs run at full speed, untraced. **Recommended**, see section 4 |
| `-s notepad.exe!0xE5C8` | the function that starts the trace (until it returns): `module!0xoffset`, `module!name`, `name` or `0xaddress` |
| `-f <path>` | start the program; `-p <pid>` / `-n <name>` attach to a running one |

Notepad opens. Type some text, do **File → Save**. The console shows:

```
Entering function (thread 12876, call 0)
Leaving function (thread 12876, call 0)
Trace done: C:\tools\frinet\tracers\frida\traces\notepad.exe_1795951052_12876_0.trace
```

`Trace done` means the recording is complete. Then press **Ctrl+C** and close Notepad.
**Don't kill the program before `Trace done`**: the end of the recording would be lost.

### Step 4: open it in IDA

In IDA (on `C:\work\notepad.exe`): **Frinet → Open Frinet trace or DB...** (or File → Load file)
and choose the `.trace`. IDA indexes it into `<trace>.db` next to it (and offers to reuse that
DB the next time). The Trace, Timeline, Registers, Memory and Call tree windows open.

---

## 4. How much to trace, and exceptions

### Size

Every executed instruction is a step of the trace. From the Notepad example:

| Traced | Result |
|---|---|
| the Save function, `-t notepad.exe` | **1,578 steps, 42 KB**, instant |
| Notepad's main function (`wWinMain`), all modules, a few minutes of use | gigabytes, and broken by exceptions |

- The trace starts when the function is entered and **stops when it returns**. A function that
  runs as long as the program (`main`/`WinMain`, a message loop, a thread procedure) records
  everything, and only ends when the program exits.
- Without `-t`, every Windows DLL the program calls is followed too: a file dialog alone runs
  millions of instructions.

**Recommendations:**

1. Hook the **smallest function** that does what you study (the file writer, not `WinMain`).
2. Use **`-t <module>`** (several `-t` for several modules). Drawback: memory written by the
   untraced DLLs is not recorded (shown as `??`); their arguments and return values still are.
3. `-m` records **every call** of the function (one file per call) instead of only the first.
4. Aim for **up to a few million steps**. The DB handles up to 2 billion, but large traces
   take disk space and time.

The first few instructions of the hooked function are not traced (Frida moves them into a
trampoline): the trace starts a few bytes after the address you gave, with their effect already
in the registers.

### Exceptions

`Got exception: flushing trace` means the program raised a processor exception. Windows code
does this all the time on purpose (RPC, COM, C++ exceptions) and handles it; the tracer writes
its buffer to disk first, just in case.

- If the trace goes on to `Trace done`: harmless.
- If it stops after it (the program keeps running): Frida's Stalker can lose the thread when an
  exception happens **inside code it follows** on 64-bit Windows. The trace so far is usable.

To avoid it: use `-t <module>` so that the DLLs, where most exceptions happen, run untraced, and
**don't hook a function that shows a dialog**: hook the one that runs after it, with its result
(not *Save As*, but the function that writes the file).

---

## 5. The windows in IDA

Everything follows **the cursor**: the current step of the trace. Some actions move it; every
window shows the program **at the cursor**. In the disassembly, the current instruction and the
few before / after it are colored (the trail).

| Window | What it shows | What you can do |
|---|---|---|
| **Trace** | the cursor (type a step number), where it is in the trace, the memory the current instruction reads / writes | step buttons: back / forward, **step over** and **step out** (also backward); click a memory event to show it |
| **Timeline** | the thin bar at the right edge: the whole trace, by module | click / drag to move in time |
| **Registers** | values at the cursor; the ones the instruction changed are marked; pointers to code or traced memory are marked | pin registers on top; previous / next change; right-click → **Follow in Memory** |
| **Memory 1, 2...** | memory as it was at the cursor (`??` = never seen by the trace until now); **follows the bytes the current instruction writes or reads** (this fork; untick *Follow memory accesses* in its right-click menu to keep an address in view) | **Go to address...**, select bytes → **Break on reads / writes / accesses**, then **Go to first / previous / next / final** access: *who wrote this?*; **Search...** (text, bytes, regex); **New Memory view** in Frinet → View |
| **Call tree** | the calls, from the trace and IDA's knowledge of the code | **Build call tree** (once); click a call to go to it; fold / unfold |
| **Story** (this fork) | what the traced function did, in words | every *step N* is a link: click it to go there; function names jump in IDA; **Save as...** Markdown / HTML |
| **Call graph** (this fork) | **flame chart**: one bar per call over time; **call graph**: who calls whom, how often | wheel: zoom, drag: pan, click: go to that time, double-click a bar: go to that call; click a function box: its **next** call |

Also: in the disassembly, right-click an instruction → **Go to first / previous / next / last
execution**; and the IDA Python console has **`frinet_cursor`**, the same cursor, for scripts
(`frinet_cursor.regs.rax`, `frinet_cursor.mem.read(addr, 16)`, `frinet_cursor.goto(1000)`).

### The Story

Open it with **Frinet → View → Story**, then **Write the story** (it builds the call tree if
needed). For the Notepad example it reads, for instance:

> step 53 **CreateFileW**: opens file (GENERIC_READ|GENERIC_WRITE) → returns `0x9f0`; …
> step 160 **LocalAlloc**: allocates 10 bytes → returns `0x1fe2ba16e60`; …
> step 183 **WriteFile**: writes 9 bytes from `0x1fe2ba16e60` to handle 0x9f0 → returns `0x1`

- Arguments are the first four (x64 `rcx`, `rdx`, `r8`, `r9`), decoded for common APIs (files,
  registry, processes, memory, strings, window messages, network...); return values come from
  `rax`. You can follow a handle or a buffer from call to call.
- A string shows *"not in trace"* when its bytes were written by untraced code (with `-t`).
- **Open...** reads a story written by hand (by you, or by an AI assistant from the trace): any
  Markdown / HTML whose links are `t:<step>` or `ea:<address>` becomes clickable.

### A typical session

1. Read the **Story** for the big picture; click the moment that interests you.
2. In **Registers**, right-click the buffer argument (`rdx`) → **Follow in Memory**.
3. Select the bytes → **Break on writes** → **Go to previous**: the instruction that wrote them.
4. Use **step out** / **step over backward** and the disassembly trail to see how it got there.

---

## 6. Troubleshooting

| Problem | Cause and fix |
|---|---|
| `Frinet: indexing failed : ... code: 1224 ... user-mapped section open` | The PyPI `frinet` 2.1.0 is installed: install this fork's package (2.3), close IDA first, then delete the half-written `<trace>.db` |
| No Frinet menu | the plugin files are not directly in `%APPDATA%\Hex-Rays\IDA Pro\plugins\frinet` (2.3); IDA older than 9.0. Look at **View → Output window** for errors |
| `No module named 'frinet'` in the Output window | `frinet` went into another Python than IDA's: use `"<IDA python>" -m pip ...` (2.2) |
| Errors mentioning `str | None`, or a Python version | IDA uses a Python older than 3.11: `idapyswitch.exe` |
| The old windows (call list, `.tenet`) still appear | the plugin of the older fork is still loaded: move it out of `plugins` (2.3) |
| `pip install C:\tools\frinet` fails: `link.exe not found` | Visual Studio Build Tools with *Desktop development with C++* are missing (restart, new Command Prompt) |
| ... `requires rustc 1.89` or newer | `rustup update` |
| ... `LNK1181: cannot open input file 'python3.lib'` | use a Python from python.org, not the Microsoft Store one |
| `Cannot compile agent.ts` | `frida` / `frida-tools` too old or mismatched: `python -m pip install -U frida frida-tools` |
| `unable to find module X (found: ...)` | the module name is wrong, or the DLL is not loaded yet when the hook is placed: use a name from the list; for a DLL loaded later, start the program, then `-p <pid>` |
| `'name' is ambiguous: ...` | give the module: `-s notepad.exe!SaveFile` |
| `Entering function` never appears | the function did not run (do the action), or the offset is wrong (step 2) |
| The trace stops after `Got exception` | section 4: `-t`, a smaller function, not one with a dialog |
| The IDA view does not follow the trace | the IDB is not the build that was traced, or IDA asked for the module and none was picked: reopen the trace and pick the module of the IDB |
| Memory shows only `??` / does not move | *Follow memory accesses* is off in that view (right-click), or the instruction at the cursor does not touch memory; otherwise the view is on an address the trace never saw: **Follow in Memory** from a register, or **Go to address...** |
| Call tree: *Stopped on the span limit* | more than 16 million calls: trace less (section 4) |
| Story: *string at ..., not in trace* | written by untraced code (`-t`): the pointer is right, the bytes are unknown |

---

## 7. Reference

### Tracer

```
python tracers/frida/tracer.py [-t MODULE ...] -s START [options] {-f PATH | -p PID | -n NAME} [-- program arguments]
```

| Option | Meaning |
|---|---|
| `-s, --start START` | function that starts the trace, until it returns: `name`, `module!name`, `module!0xoffset`, `0xaddress` |
| `-t, --traced-module MODULE` | trace only this module (repeat for several); default: every module |
| `-m, --multi-run` | every call of the function, one file per call |
| `--child NAME` | (this fork) trace the process `NAME` started by the target (a launcher, an IDE runner, a service host), from its first instruction; the target itself is not traced |
| `--cwd DIR` | (this fork) working directory of the started program |
| `-f PATH` / `-p PID` / `-n NAME` / `-W PATTERN` | start a program / attach by PID / by name / wait for it to be started |
| `--env KEY=VALUE` | environment variable for the started program |
| `-U`, `-D ID`, `-H HOST` | USB device / device by ID / remote frida-server |

Arguments of the started program go after `--`: `-f C:\app.exe -- --verbose input.txt`.

Example of `--child`: an IDE launches the program you study:

```bat
python tracer.py --child target.exe -t target.exe -s target.exe!0x1A2B0 -n ide.exe
```

Traces go to `tracers\frida\traces\<process>_<time>_<thread>_<call>.trace`.

### Indexing without IDA

```bat
"<python>" -c "import frinet; frinet.index(r'trace.trace', r'trace.db').result()"
```

or the CLI (`cargo install --path C:\tools\frinet\crates\cli`, then
`frinet index trace.trace trace.db`).

### Scripting

```python
import frinet
trace = frinet.open(r"C:\...\notepad.exe_..._0.trace.db")
notepad = trace.module("notepad.exe")
for time in trace.pc.times_with(notepad.start + 0xE531):   # every WriteFile call site execution
    before = trace.at(time - 1)
    print(time, hex(before.regs["rcx"]), before.regs["r8"])
```
