#!/usr/bin/env python3

import os
import re
import time
import typing

import frida
from frida_tools.application import ConsoleApplication, await_ctrl_c
from frida_tools.cli_formatting import format_diagnostic

ASSETS_DIR = os.path.dirname(os.path.abspath(__file__))
TRACES_DIR = os.path.join(ASSETS_DIR, "traces")
# Frida architecture name -> C file of the tracer
ARCH_SOURCES = {"x64": "x64.c", "arm64": "arm64.c", "ia32": "x86.c"}


class AgentExports(typing.Protocol):
    def arch(self) -> str: ...
    def trace(
        self,
        traced_modules: list[str] | None,
        start_spec: str,
        oneshot: bool,
        c_src: str,
        no_mem: bool = False,
        end_spec: str | None = None,
    ) -> None: ...
    def end(self) -> None: ...


def read_asset(name: str) -> str:
    """Read asset file content by name"""
    with open(os.path.join(ASSETS_DIR, name)) as fd:
        return fd.read()


def bundle_multiple_c_files(*names: str) -> str:
    """Bundle multiple C files into one bundle"""
    bundle = ""
    for name in names:
        # emit bundle mapping info (for better error messages from the C compiler)
        bundle += f'#line 1 "{name}"\n'
        bundle += read_asset(name)
    return bundle


class TraceApplication(ConsoleApplication):
    def __init__(self):
        self.script: frida.Script | None = None
        self.trace_prefix: str = ""
        self.traced_modules: list[str] | None = None
        self.start_spec: str = ""
        self.multi_run: bool = False
        self.no_mem: bool = False
        self.end_spec: str | None = None
        # --child: trace a process started by the target instead of the target itself
        self.child_name: str | None = None
        self.child_session: frida.core.Session | None = None
        # fork()ed copies watched until they exec() (Linux/macOS launchers)
        self.gating_sessions: list = []
        self.agent_src: str = ""
        super().__init__(await_ctrl_c)

    @property
    def agent(self) -> AgentExports:
        return typing.cast(AgentExports, self.script.exports_sync)

    def _usage(self):
        return "%(prog)s [options] [-t MODULE ...] -s START target"

    def _add_options(self, parser):
        parser.add_argument(
            "-t",
            "--traced-module",
            action="append",
            metavar="MODULE",
            help="restrict the trace to this module, repeat for several (default: every module)",
        )
        parser.add_argument(
            "-s",
            "--start",
            required=True,
            help="function triggering the trace, until it returns: symbol, module!symbol, module!0xoffset or 0xabsolute",
        )
        parser.add_argument(
            "-e",
            "--end",
            help="end the trace when this instruction is reached instead of at the return of START "
            "(same forms as --start, the instruction itself is not traced)",
        )
        parser.add_argument(
            "-m",
            "--multi-run",
            action="store_true",
            help="trace every call (one file per call) instead of only the first one",
        )
        parser.add_argument(
            "--no-mem",
            "--nomem",
            dest="no_mem",
            action="store_true",
            help="do not record the memory accesses: smaller traces and indexes, the registers and "
            "the instruction path are kept",
        )
        parser.add_argument(
            "--child",
            metavar="NAME",
            help="trace the process NAME started by the target (e.g. a launcher), caught "
            "suspended before it runs; the target itself is not traced",
        )
        parser.add_argument(
            "--cwd",
            metavar="DIR",
            help="working directory of the spawned process (-f)",
        )

    def _initialize(self, parser, options, args):
        self.traced_modules = options.traced_module
        self.start_spec = options.start
        self.multi_run = options.multi_run
        self.no_mem = options.no_mem
        self.end_spec = options.end
        self.child_name = options.child
        if options.cwd:
            # frida-tools passes --aux options to spawn(): cwd is one of them
            self._aux = [*(self._aux or []), f"cwd=(string){options.cwd}"]

    def _needs_target(self):
        return True

    def _start(self):
        os.makedirs(TRACES_DIR, exist_ok=True)

        try:
            self.agent_src = self.compile_js_agent()
        except frida.InvalidArgumentError:
            self.fail_and_exit("Cannot compile agent.ts")
            return

        if self.child_name:
            self.wait_for_child()
            return

        process_name = self._device.get_process_by_pid(self._target_pid).name
        if not self.instrument(self._session, process_name):
            return

        # resume the process if it was spawned suspended (frida_tool -f)
        self._resume()
        self._update_status("Tracing... CTRL+C to stop")

    # ---------- --child: catch a process started by the target ----------
    def wait_for_child(self):
        """Child gating on the target: every process it starts is held suspended"""
        self._device.on("child-added", lambda child: self._reactor.schedule(lambda: self.on_child(child)))
        self._session.enable_child_gating()
        self._resume()
        self._update_status(f"Waiting for the target to start {self.child_name}... CTRL+C to stop")

    def child_matches(self, child) -> bool:
        path = child.path or child.identifier or ""
        name = re.split(r"[\\/]", path)[-1].lower()
        wanted = self.child_name.lower()
        return name == wanted or os.path.splitext(name)[0] == wanted

    def on_child(self, child):
        path = child.path or child.identifier or "?"
        if self.child_session is None and child.origin == "fork" and not self.child_matches(child):
            # a copy of the launcher that will probably exec() the target: watch it too
            try:
                session = self._device.attach(child.pid, realm=self._realm)
                session.enable_child_gating()
                self.gating_sessions.append(session)
            except frida.InvalidOperationError:
                pass
            self._device.resume(child.pid)
            return
        if self.child_session is not None or not self.child_matches(child):
            self._print(f"Ignoring child {path} (PID {child.pid})")
            self._device.resume(child.pid)
            return

        self._print(f"Caught child {path} (PID {child.pid})")
        try:
            self.child_session = self._device.attach(child.pid, realm=self._realm)
            name = re.split(r"[\\/]", path)[-1]
            if self.instrument(self.child_session, name):
                self._update_status(f"Tracing {name}... CTRL+C to stop")
        finally:
            # let the parent go on starting other processes untouched
            for session in [self._session, *self.gating_sessions]:
                try:
                    session.disable_child_gating()
                except frida.InvalidOperationError:
                    pass
            self._device.resume(child.pid)

    # ---------- tracing a session ----------
    def instrument(self, session, process_name: str) -> bool:
        """Loads the agent in `session` and starts tracing, False on failure"""
        self.trace_prefix = f"{process_name}_{int(time.time())}"
        self.script = session.create_script(self.agent_src)
        # Add frida_tools --debug support
        self._on_script_created(self.script)
        self.script.on("message", self.on_message)
        self.script.load()

        arch = self.agent.arch()
        if arch not in ARCH_SOURCES:
            self.fail_and_exit(f"Process architecture {arch} is not supported")
            return False

        try:
            self.agent.trace(
                self.traced_modules,
                self.start_spec,
                not self.multi_run,
                bundle_multiple_c_files(ARCH_SOURCES[arch], "common.c"),
                self.no_mem,
                self.end_spec,
            )
        except frida.RPCException as exc:
            self.fail_and_exit(f"Cannot start tracing: {str(exc).splitlines()[0]}")
            return False
        return True

    def compile_js_agent(self) -> str:
        def on_compiler_diagnostics(diagnostics: list[dict]):
            for diagnostic in diagnostics:
                self._print(format_diagnostic(diagnostic, ASSETS_DIR))

        compiler = frida.Compiler()
        compiler.on("diagnostics", on_compiler_diagnostics)
        return compiler.build(
            os.path.join(ASSETS_DIR, "agent.ts"),
            project_root=ASSETS_DIR,
            type_check="none",
        )

    def fail_and_exit(self, message: str):
        self._update_status(message)
        if self._spawned_pid is not None:
            self._device.kill(self._spawned_pid)
        self._exit(1)

    def _stop(self):
        if self.script is None:
            return

        try:
            self.agent.end()
            self.script.unload()
        except frida.InvalidOperationError:
            pass  # process already gone

        self.script = None
        if self.child_session is not None:
            try:
                self.child_session.detach()
            except frida.InvalidOperationError:
                pass
            self.child_session = None

    def build_trace_path(self, tid: int, call: int) -> str:
        filename = f"{self.trace_prefix}_{tid}_{call}.trace"
        return os.path.join(TRACES_DIR, filename)

    def on_message(self, msg: dict, data: bytes | None):
        if msg["type"] == "error":
            self._print(f"Script error: {msg.get('stack', msg['description'])}")
            return

        payload = msg["payload"]
        if payload["id"] == "exception":
            self.script.post({"type": "exception_ack"})
            return

        path = self.build_trace_path(payload["tid"], payload["call"])
        if payload["id"] == "start":
            self._print(f"New trace: {path}")
            with open(path, "wb") as fd:
                fd.write(build_trace_header(payload["registers"], payload["modules"]))
            return

        if payload["id"] == "end":
            self._print(f"Trace done: {path}")
            return

        # payload['id'] == 'trace'
        with open(path, "ab") as fd:
            fd.write(data)


def build_trace_header(registers: str, modules: list[dict]) -> bytes:
    header = "FRINET-TRACE 1\n" + registers
    for module in modules:
        module_name = module["name"].replace(" ", "_")
        header += f"module {module_name} {module['start']} {module['end']}\n"
    header += "end\n"
    return header.encode("utf-8")


def main():
    TraceApplication().run()


if __name__ == "__main__":
    main()
