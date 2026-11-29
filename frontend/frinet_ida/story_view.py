"""
The story window: a readable account of the trace (story.py) where every time
and function is a link, following the time of the session.

  * t:<time> links move the cursor (every window and the IDA view follow)
  * ea:<address> links show a function in the IDA view
  * the paragraph about the current time is highlighted (Sync)
  * Save as... writes Markdown or HTML; Open... reads a story written by hand
    with the same links
"""
import bisect
import os
import re
from typing import Callable

import ida_idp
import ida_kernwin

from .callmodel import get_call_model
from .qt.QtCore import QUrl
from .qt.QtGui import QTextCharFormat, QTextCursor, QTextFormat
from .qt.QtWidgets import (
    QCheckBox,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QTextBrowser,
    QTextEdit,
    QVBoxLayout,
)
from .session import Session
from .story import FrinetTraceData, StoryGenerator, to_html, to_markdown
from .widget import FrinetWidget
from . import theme

TIME_LINK = re.compile(r"^t:(\d+)$")


class StoryIdbHooks(ida_idp.IDB_Hooks):
    """Renaming a function in IDA renames it in the story"""

    def __init__(self, widget: "StoryWidget"):
        super().__init__()
        self.widget = widget

    def renamed(self, *args) -> int:
        self.widget.names_changed()
        return 0


class StoryWidget(FrinetWidget):
    def __init__(self, session: Session, memory_view_ids: Callable[[], list[int]]):
        super().__init__(session, memory_view_ids)
        self.model = None
        self.blocks = []
        self.generated = False
        self._positions: list = []  # sorted (time, position of its paragraph)
        self.setup_ui()

        self.hooks = StoryIdbHooks(self)
        self.hooks.hook()
        self.destroyed.connect(lambda *_: self.hooks.unhook())
        session.calltree_changed.connect(self.generate)

        self.model = get_call_model(session, build=False)
        if self.model is not None:
            self.generate()
        else:
            self.status.setText("Writes the story from the call tree of the trace")

    def setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(2, 2, 2, 2)
        bar = QHBoxLayout()
        self.build_button = QPushButton("Write the story", self)
        self.build_button.setToolTip("Build the call tree if needed, then write the story")
        self.build_button.clicked.connect(lambda: self.generate(build=True))
        open_b = QPushButton("Open...", self)
        open_b.setToolTip("Open a story written by hand (Markdown or HTML, with t:<time> links)")
        open_b.clicked.connect(self.open_file)
        save_b = QPushButton("Save as...", self)
        save_b.clicked.connect(self.save_file)
        self.sync = QCheckBox("Sync", self)
        self.sync.setToolTip("Highlight the paragraph about the current time")
        self.sync.setChecked(True)
        self.sync.toggled.connect(lambda on: self.on_time_update() if on else self.view.setExtraSelections([]))
        self.status = QLabel("", self)
        for w in (self.build_button, open_b, save_b, self.sync):
            bar.addWidget(w)
        bar.addStretch()
        bar.addWidget(self.status)
        layout.addLayout(bar)

        self.view = QTextBrowser(self)
        self.view.setOpenLinks(False)
        self.view.anchorClicked.connect(self._on_link)
        theme.apply_view_palette(self.view)
        layout.addWidget(self.view)

    # ---------- content ----------
    def generate(self, build: bool = False) -> None:
        model = get_call_model(self.session, build=build)
        if model is None:
            return
        self.model = model
        self.blocks = StoryGenerator(
            model, FrinetTraceData(self.session.trace), self.session.to_idb_addr
        ).run()
        self.generated = True
        self.build_button.setText("Rewrite")
        self.status.setText("")
        self._show(to_html(self.blocks), html=True)

    def names_changed(self) -> None:
        if self.model is None or not self.generated:
            return
        self.model.names_changed()
        bar = self.view.verticalScrollBar().value()
        self.generate()
        self.view.verticalScrollBar().setValue(bar)

    def _show(self, text: str, html: bool) -> None:
        if html:
            self.view.setHtml(text)
        else:
            self.view.setMarkdown(text)
        self._compact_headings()
        self._index_links()
        self.on_time_update()

    def open_file(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Open story", "", "Stories (*.md *.markdown *.html *.htm *.txt);;All Files (*.*)")
        if not path:
            return
        with open(path, "r", encoding="utf-8", errors="replace") as fd:
            text = fd.read()
        self.generated = False
        self.status.setText(os.path.basename(path))
        self._show(text, html=path.lower().endswith((".html", ".htm")))

    def save_file(self) -> None:
        path, _ = QFileDialog.getSaveFileName(
            self, "Save story", "story.md", "Markdown (*.md);;HTML (*.html)")
        if not path:
            return
        if path.lower().endswith((".html", ".htm")):
            text = to_html(self.blocks) if self.generated else self.view.toHtml()
        else:
            text = to_markdown(self.blocks) if self.generated else self.view.toMarkdown()
        with open(path, "w", encoding="utf-8", newline="\n") as fd:
            fd.write(text)
        self.status.setText(f"Saved {os.path.basename(path)}")

    def _compact_headings(self) -> None:
        """Qt sizes <h1>..<h3> with a relative step (xx-large...): lower it"""
        steps = {1: 1, 2: 0, 3: 0}
        block = self.view.document().begin()
        while block.isValid():
            level = block.blockFormat().headingLevel()
            if level:
                cur = QTextCursor(block)
                cur.movePosition(QTextCursor.MoveOperation.StartOfBlock)
                cur.movePosition(QTextCursor.MoveOperation.EndOfBlock, QTextCursor.MoveMode.KeepAnchor)
                cf = QTextCharFormat()
                cf.setProperty(QTextFormat.Property.FontSizeAdjustment, steps.get(level, 0))
                cf.setFontWeight(700)
                cur.mergeCharFormat(cf)
                bf = block.blockFormat()
                bf.setTopMargin(2 if level == 1 else 8)
                bf.setBottomMargin(3)
                cur.setBlockFormat(bf)
            block = block.next()

    def _index_links(self) -> None:
        """Every time link of the document: (time, start of its paragraph)"""
        pos = []
        block = self.view.document().begin()
        while block.isValid():
            it = block.begin()
            while not it.atEnd():
                frag = it.fragment()
                if frag.isValid():
                    m = TIME_LINK.match(frag.charFormat().anchorHref() or "")
                    if m:
                        pos.append((int(m.group(1)), block.position()))
                it += 1
            block = block.next()
        pos.sort()
        self._positions = pos

    # ---------- links ----------
    def _on_link(self, url: QUrl) -> None:
        href = url.toString()
        scheme, _, rest = href.partition(":")
        if scheme == "t" and rest.isdigit():
            self.session.goto(self.session.trace.clamp_time(int(rest)))
        elif scheme == "ea":
            try:
                ida_kernwin.jumpto(int(rest, 16))
            except ValueError:
                pass
        elif scheme in ("http", "https"):
            from .qt.QtGui import QDesktopServices

            QDesktopServices.openUrl(url)

    # ---------- follow the time ----------
    def on_time_update(self) -> None:
        if not self.sync.isChecked() or not self._positions:
            return
        t = self.session.time
        i = bisect.bisect_right(self._positions, (t, float("inf"))) - 1
        if i < 0:
            self.view.setExtraSelections([])
            return
        best = self._positions[i][0]
        # the same moment can be mentioned twice (key events + steps): the last one
        block_pos = max(p for (tt, p) in self._positions if tt == best)
        cursor = QTextCursor(self.view.document())
        cursor.setPosition(block_pos)
        sel = QTextEdit.ExtraSelection()
        fmt = QTextCharFormat()
        fmt.setBackground(theme.accents().trace_current)  # the color of the current instruction
        fmt.setProperty(QTextFormat.Property.FullWidthSelection, True)
        sel.format = fmt
        sel.cursor = cursor
        self.view.setExtraSelections([sel])
        self.view.setTextCursor(cursor)
        self.view.ensureCursorVisible()
