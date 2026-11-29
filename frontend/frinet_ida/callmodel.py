"""
The calls of a trace as one tree, for the Story and Graph windows.

The call tree of the DB (`frinet.Calltree`) knows the calls into traced code,
with their exact times. A call into untraced code (an API of a DLL the tracer
did not follow, `-t module`) only leaves there a short span at its return
address, without a name: `build_call_model` replaces those with "api" events,
found from the call instructions IDA knows, named from the IDB imports.

The model itself (`CallModel`, `CallEvent`) is plain Python, so that the views
built on it can be tested outside IDA.
"""

import bisect
from typing import Callable, Optional

ROOT, CALL, API = "root", "call", "api"

#: past this many API calls, the others are left out (huge traces)
MAX_API_EVENTS = 200_000


class CallEvent:
    """A call (or the traced function itself, the root) between two times"""

    __slots__ = ("kind", "start", "end", "depth", "parent", "children",
                 "entry", "site", "api_name", "api_target")

    def __init__(self, kind: str, start: int, end: int, *, entry: Optional[int] = None,
                 site: Optional[int] = None, api_name: Optional[str] = None,
                 api_target: Optional[int] = None):
        self.kind = kind
        self.start = start            # time of the first step (an API: of its call)
        self.end = end                # time of the last step
        self.depth = 0
        self.parent: Optional["CallEvent"] = None
        self.children: list["CallEvent"] = []
        self.entry = entry            # trace address of the function (calls, root)
        self.site = site              # trace address of the call instruction
        self.api_name = api_name      # "KERNEL32!WriteFile" (APIs)
        self.api_target = api_target  # trace address the API call went to, if known

    @property
    def key(self) -> str:
        """Identity of the callee: same key = same function"""
        if self.kind == API:
            return "api:" + (self.api_name or "?")
        return f"fn:{self.entry:#x}" if self.entry is not None else "fn:?"

    def __repr__(self) -> str:
        what = self.api_name if self.kind == API else (hex(self.entry) if self.entry is not None else "?")
        return f"<{self.kind} {what} {self.start}-{self.end}>"


class CallModel:
    """The call tree of one trace, and how to name its functions"""

    def __init__(self, root: CallEvent, namer: Callable[[CallEvent], str], title: str = ""):
        self.root = root
        self.namer = namer
        self.title = title
        self.events: list[CallEvent] = []     # every call / API, in time order
        self._listeners: list[Callable[[], None]] = []
        self._names: dict = {}
        self._finish(root, 0)

    def _finish(self, ev: CallEvent, depth: int) -> None:
        ev.children.sort(key=lambda c: c.start)
        for c in ev.children:
            c.parent = ev
            c.depth = depth
            self.events.append(c)
            self._finish(c, depth + 1)

    # ---------- time ----------
    @property
    def time_range(self) -> tuple[int, int]:
        return self.root.start, self.root.end

    def active_path(self, t: int) -> list:
        """Chain of events (root .. deepest) active at time t"""
        path = [self.root]
        node = self.root
        while node.children:
            kids = node.children
            starts = [k.start for k in kids]
            i = bisect.bisect_right(starts, t) - 1
            nxt = None
            while i >= 0:
                k = kids[i]
                if k.kind == API:
                    if k.start == t:  # exactly on the API call
                        nxt = k
                        break
                    i -= 1
                    continue
                if k.start <= t <= k.end:
                    nxt = k
                break
            if nxt is None:
                break
            path.append(nxt)
            if nxt.kind == API:
                break
            node = nxt
        return path

    @staticmethod
    def call_time(ev: CallEvent) -> int:
        """Time of the call instruction (the step before the callee starts)"""
        if ev.kind == API:
            return ev.start
        return max(0, ev.start - 1) if ev.site is not None else ev.start

    # ---------- names ----------
    def name(self, ev: CallEvent) -> str:
        key = ev.key
        if key not in self._names:
            self._names[key] = self.namer(ev)
        return self._names[key]

    def names_changed(self) -> None:
        self._names.clear()
        for fn in list(self._listeners):
            try:
                fn()
            except RuntimeError:  # widget already deleted
                self._listeners.remove(fn)

    def add_listener(self, fn: Callable[[], None]) -> None:
        self._listeners.append(fn)

    def remove_listener(self, fn: Callable[[], None]) -> None:
        if fn in self._listeners:
            self._listeners.remove(fn)


def assemble(spans: list, apis: list, is_api_marker: Callable) -> CallEvent:
    """
    Builds the event tree.
      spans: (index, entrypoint, time_min, time_max, parent_index, call_site)
             in the order of the call tree (a parent before its children)
      apis:  (time, site, api_name, api_target), any order
      is_api_marker(span tuple): the span is the trace of an untraced call
    """
    by_span: dict = {}
    roots: list[CallEvent] = []
    for index, entry, tmin, tmax, parent, site in spans:
        if is_api_marker((index, entry, tmin, tmax, parent, site)):
            by_span[index] = by_span.get(parent)  # its time belongs to the caller
            continue
        ev = CallEvent(CALL, tmin, tmax, entry=entry, site=site)
        by_span[index] = ev
        holder = by_span.get(parent) if parent is not None else None
        (holder.children if holder is not None else roots).append(ev)

    if len(roots) == 1:
        root = roots[0]
        root.kind = ROOT
    else:  # several top level spans (or none): a synthetic root holds them
        start = min((r.start for r in roots), default=0)
        end = max((r.end for r in roots), default=0)
        root = CallEvent(ROOT, start, end, entry=roots[0].entry if roots else None)
        root.children = roots

    # each API call goes into the innermost call running at its time:
    # descend from the root, a binary search over each level (children sorted)
    starts_of: dict = {}

    def sorted_children(ev: CallEvent) -> tuple:
        key = id(ev)
        if key not in starts_of:
            ev.children.sort(key=lambda c: c.start)
            starts_of[key] = [c.start for c in ev.children]
        return ev.children, starts_of[key]

    placed: list = []
    for t, site, name, target in sorted(apis):
        holder = root
        while True:
            kids, starts = sorted_children(holder)
            i = bisect.bisect_right(starts, t) - 1
            if i >= 0 and kids[i].kind == CALL and kids[i].start <= t <= kids[i].end:
                holder = kids[i]
            else:
                break
        placed.append((holder, CallEvent(API, t, t + 1, site=site, api_name=name, api_target=target)))
    for holder, ev in placed:  # appended after the walk, which uses the sorted lists
        holder.children.append(ev)
    return root


# =====================================================================
# From a frinet session in IDA
# =====================================================================
def build_call_model(session, tree, progress: Optional[Callable[[str], None]] = None) -> CallModel:
    """The model of the open trace, from its call tree and the IDB"""
    import ida_funcs

    trace = session.trace
    pc = trace.pc

    sites = call_sites(session)               # trace addr -> (resume, ea)
    resumes = {resume for resume, _ in sites.values()}

    spans = []
    for index in range(len(tree)):
        s = tree.span(index)
        tmin, tmax = s.time_range
        prev = pc.value_at(tmin - 1) if tmin > 0 else None
        site = prev if prev in sites else None
        spans.append((index, s.entrypoint, tmin, tmax, s.parent, site))

    def is_api_marker(span) -> bool:
        _index, entry, tmin, tmax, _parent, _site = span
        return entry in resumes and tmax - tmin <= 1

    if progress:
        progress("finding the API calls")
    apis = []
    imports = import_names()
    for addr, (resume, ea) in sites.items():
        for t in pc.times_with(addr):
            if pc.value_at(t + 1) != resume:
                continue  # went into traced code: a call span already
            target = call_target(session, ea, t)
            apis.append((t, addr, api_name(session, ea, target, imports), target))
            if len(apis) >= MAX_API_EVENTS:
                break
        if len(apis) >= MAX_API_EVENTS:
            break

    root = assemble(spans, apis, is_api_marker)

    def namer(ev: CallEvent) -> str:
        if ev.kind == API:
            return short_api_name(ev.api_name or "?")
        return function_name(session, ev.entry)

    title = function_name(session, root.entry) if root.entry is not None else "trace"
    return CallModel(root, namer, title)


def short_api_name(name: str) -> str:
    """API-MS-WIN-CORE-SHLWAPI-LEGACY-L1-1-0!PathFileExistsW -> PathFileExistsW"""
    dll, sep, func = name.partition("!")
    if sep and dll.upper().startswith(("API-MS-WIN-", "EXT-MS-WIN-")):
        return func
    return name


def call_sites(session) -> dict:
    """Every call instruction the trace executed in the module: addr -> (resume, ea)"""
    import ida_bytes
    import ida_funcs
    import ida_ua

    out = {}
    for addr in session.trace.pc.distinct_values():
        ea = session.to_idb_addr(addr)
        if ea is None or ida_funcs.get_func(ea) is None:
            continue
        mnem = (ida_ua.print_insn_mnem(ea) or "").lower()
        if mnem in ("call", "bl", "blr", "blraa", "blraaz", "blrab", "blrabz"):
            out[addr] = (addr + ida_bytes.get_item_size(ea), ea)
    return out


def import_names() -> dict:
    """IDB address of each import slot -> "DLL!name" """
    import ida_nalt

    out = {}
    for i in range(ida_nalt.get_import_module_qty()):
        dll = (ida_nalt.get_import_module_name(i) or "?").rsplit(".", 1)[0].upper()

        def cb(ea, name, ordinal, dll=dll):
            out[ea] = f"{dll}!{name or f'Ordinal_{ordinal}'}"
            return True

        ida_nalt.enum_import_names(i, cb)
    return out


def call_target(session, ea: int, t: int) -> Optional[int]:
    """Where the call at `ea` (executed at time t) went, from its operand"""
    import ida_ua

    insn = ida_ua.insn_t()
    if not ida_ua.decode_insn(insn, ea):
        return None
    op = insn.ops[0]
    state = session.trace.at(t)
    try:
        if op.type in (ida_ua.o_near, ida_ua.o_far):
            return session.to_trace_addr(op.addr)
        if op.type == ida_ua.o_mem:  # call [import slot]
            slot = session.to_trace_addr(op.addr)
            if slot is None:
                return None
            raw = state.mem.read_with_unknowns(slot, session.pointer_size)
            if any(b is None for b in raw):
                return None
            return int.from_bytes(bytes(raw), "little")
        if op.type == ida_ua.o_reg:
            import ida_idp

            reg = ida_idp.get_reg_name(op.reg, session.pointer_size).lower()
            return state.regs[reg] if reg in state.regs else None
    except Exception:
        return None
    return None


def api_name(session, ea: int, target: Optional[int], imports: dict) -> str:
    """Name of the API a call reaches: the import slot, else the target module"""
    import ida_ua

    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea):
        op = insn.ops[0]
        if op.type == ida_ua.o_mem and op.addr in imports:
            return imports[op.addr]
        if op.type in (ida_ua.o_near, ida_ua.o_far) and op.addr in imports:
            return imports[op.addr]
    if target is not None:
        module = session.trace.module_at(target)
        if module is not None:
            off = target - module.start
            return f"{module.name.rsplit('.', 1)[0].upper()}+{off:#x}"
        return f"{target:#x}"
    return "indirect call"


def function_name(session, entry: Optional[int]) -> str:
    """IDA name of the function at a trace address (PDB symbols, your renames)"""
    import ida_funcs

    if entry is None:
        return "?"
    ea = session.to_idb_addr(entry)
    if ea is None:
        module = session.trace.module_at(entry)
        if module is None:
            return f"{entry:#x}"
        off = entry - module.start
        return module.name if off == 0 else f"{module.name}+{off:#x}"
    from .names import short_name

    return short_name(ea) or f"sub_{ea:X}"


def get_call_model(session, build: bool = True) -> Optional[CallModel]:
    """
    The call model of the session, shared by the Story and Graph windows,
    built once per call tree (building the call tree first if needed)
    """
    from .program_info import ensure_calltree

    tree = session.calltree
    cached = getattr(session, "_frinet_call_model", None)
    if cached is not None and cached[0] is tree and tree is not None:
        return cached[1]
    if not build:
        return None
    tree = ensure_calltree(session)
    if tree is None:
        return None
    import ida_kernwin

    ida_kernwin.show_wait_box("HIDECANCEL\nFrinet: naming the calls")
    try:
        model = build_call_model(session, tree)
    finally:
        ida_kernwin.hide_wait_box()
    session._frinet_call_model = (tree, model)
    return model
