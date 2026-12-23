"""Pure-Python vector PDF 1.4 report designer (zero external dependencies).

Produces polished multi-page security assessment PDFs featuring:
- Deep navy executive hero cover banner with teal/cyan accent bar
- Running headers & footers with accurate 'Page X of Y' numbering
- Rounded-style KPI summary cards with colored top accent bars
- Crisp horizontal vector bar charts
- Zebra-striped styled tables with multi-line wrapping & automatic header repeat
- Semantic colored severity/evidence pill badges
- Tinted callout/evidence boxes and key-value metadata grids
"""

from dataclasses import dataclass

PAGE_W = 612.0
PAGE_H = 792.0
MARGIN_X = 38.0
CONTENT_W = PAGE_W - 2 * MARGIN_X  # 536 pt
FOOTER_Y = 38.0
MIN_CONTENT_Y = 58.0
CONT_TOP_Y = PAGE_H - 64.0

# Brand palette (crisp print-friendly executive security theme)
NAVY_DARK = "#071426"
NAVY_MID = "#0E233A"
NAVY_SOFT = "#16324F"
TEAL = "#14B8A6"
MINT = "#2EF2C9"
CYAN = "#0EA5E9"
INDIGO = "#6366F1"
SLATE_TEXT = "#1E293B"
MUTED_TEXT = "#64748B"
BORDER = "#D4E2EC"
ZEBRA = "#F4F8FB"
CARD_BG = "#F1F7FA"
WHITE = "#FFFFFF"

BADGE_COLORS: dict[str, tuple[str, str]] = {
    "critical": ("#FEE2E2", "#B91C1C"),
    "high": ("#FFE4E6", "#BE123C"),
    "medium": ("#FEF3C7", "#B45309"),
    "low": ("#E0F2FE", "#0369A1"),
    "informational": ("#CCFBF1", "#0F766E"),
    "confirmed": ("#DCFCE7", "#15803D"),
    "likely": ("#FEF3C7", "#B45309"),
    "potential": ("#E0F2FE", "#0369A1"),
    "not tested": ("#F1F5F9", "#475569"),
    "not detected": ("#F1F5F9", "#475569"),
    "verified": ("#DCFCE7", "#15803D"),
    "observed": ("#E0F2FE", "#0369A1"),
    "historical": ("#E0E7FF", "#4338CA"),
    "inferred": ("#FEF3C7", "#B45309"),
    "redacted": ("#F3E8FF", "#7E22CE"),
    "conflicting": ("#FFE4E6", "#BE123C"),
    "unavailable": ("#F1F5F9", "#64748B"),
    "valid": ("#DCFCE7", "#15803D"),
    "expired": ("#FEE2E2", "#B91C1C"),
}

_CHAR_MAP = str.maketrans({
    "—": "--",
    "–": "-",
    "―": "-",
    "→": "->",
    "←": "<-",
    "↳": ">",
    "•": "-",
    "·": "|",
    "“": '"',
    "”": '"',
    "‘": "'",
    "’": "'",
    "…": "...",
    "\u00a0": " ",
    "\t": "  ",
})


def _clean_text(value: object) -> str:
    text = str(value if value is not None else "").translate(_CHAR_MAP)
    cleaned = "".join(ch if (32 <= ord(ch) <= 126 or ch == "\n") else " " for ch in text)
    return cleaned


def _pdf_escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _rgb(hex_color: str) -> str:
    h = hex_color.lstrip("#")
    if len(h) != 6:
        return "0 0 0"
    r = int(h[0:2], 16) / 255.0
    g = int(h[2:4], 16) / 255.0
    b = int(h[4:6], 16) / 255.0
    return f"{r:.3f} {g:.3f} {b:.3f}"


def estimate_text_width(text: str, font: str, size: float) -> float:
    """Estimate rendered width in points for Standard 14 Type1 fonts."""
    if not text:
        return 0.0
    if font == "F3":  # Courier fixed width
        return len(text) * size * 0.60
    total = 0.0
    for ch in text:
        if ch in "iIljt.,:;!|'\"()[]":
            total += 0.28
        elif ch in "f r-":
            total += 0.32
        elif ch in "mwMW@#%&":
            total += 0.80
        elif ch.isupper():
            total += 0.66
        else:
            total += 0.52
    if font == "F2":  # Helvetica-Bold slightly wider
        total *= 1.07
    return total * size


def wrap_text(text: object, font: str, size: float, max_width: float) -> list[str]:
    """Wrap text (including long URLs/hashes) cleanly into lines fitting max_width."""
    cleaned = _clean_text(text)
    if not cleaned:
        return [""]
    usable = max(24.0, max_width)
    out: list[str] = []
    for paragraph in cleaned.splitlines():
        words = paragraph.split(" ")
        if not words:
            out.append("")
            continue
        cur = ""
        for word in words:
            if not word:
                continue
            candidate = word if not cur else f"{cur} {word}"
            if estimate_text_width(candidate, font, size) <= usable:
                cur = candidate
                continue
            if cur:
                out.append(cur)
                cur = ""
            # Break single overly long token (URL, serial, fingerprint)
            if estimate_text_width(word, font, size) <= usable:
                cur = word
            else:
                chunk = ""
                for ch in word:
                    if estimate_text_width(chunk + ch, font, size) <= usable:
                        chunk += ch
                    else:
                        if chunk:
                            out.append(chunk)
                        chunk = ch
                cur = chunk
        if cur:
            out.append(cur)
    return out or [""]


@dataclass
class _PageCanvas:
    commands: list[str]


class StyledPdfBuilder:
    """High-level layout engine for generating polished WASPA Pro PDF reports."""

    def __init__(self, report_title: str, report_subtitle: str, target_label: str, scan_id: str = ""):
        self.report_title = _clean_text(report_title)
        self.report_subtitle = _clean_text(report_subtitle)
        self.target_label = _clean_text(target_label)
        self.scan_id = _clean_text(scan_id or "Direct / CLI")
        self.pages: list[_PageCanvas] = []
        self.cursor_y = PAGE_H - 40.0
        self._new_page(is_cover=True)

    @property
    def _cmds(self) -> list[str]:
        return self.pages[-1].commands

    def _new_page(self, is_cover: bool = False) -> None:
        self.pages.append(_PageCanvas(commands=[]))
        if not is_cover:
            # Sleek continuation page header
            self._rect(0, PAGE_H - 36, PAGE_W, 36, fill=NAVY_DARK)
            self._rect(0, PAGE_H - 39, PAGE_W, 3, fill=TEAL)
            self._text(MARGIN_X, PAGE_H - 22, "WASPA PRO", font="F2", size=9.5, color=MINT)
            self._text(MARGIN_X + 64, PAGE_H - 22, f"|  {self.report_title}", font="F1", size=8.5, color="#CBD5E1")
            right_txt = self.target_label
            if estimate_text_width(right_txt, "F3", 8.0) > 220:
                right_txt = right_txt[:38] + "..."
            rw = estimate_text_width(right_txt, "F3", 8.0)
            self._text(PAGE_W - MARGIN_X - rw, PAGE_H - 22, right_txt, font="F3", size=8.0, color="#7DD3FC")
            self.cursor_y = CONT_TOP_Y
        else:
            self.cursor_y = PAGE_H

    def _ensure_space(self, height: float) -> bool:
        """Ensure vertical space remains; returns True if a new page was started."""
        if self.cursor_y - height < MIN_CONTENT_Y:
            self._new_page(is_cover=False)
            return True
        return False

    # Low-level primitives
    def _rect(self, x: float, y: float, w: float, h: float, *, fill: str | None = None, stroke: str | None = None, line_w: float = 0.6) -> None:
        if fill and stroke:
            self._cmds.append(f"{line_w:.2f} w {_rgb(fill)} rg {_rgb(stroke)} RG {x:.2f} {y:.2f} {w:.2f} {h:.2f} re B")
        elif fill:
            self._cmds.append(f"{_rgb(fill)} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f")
        elif stroke:
            self._cmds.append(f"{line_w:.2f} w {_rgb(stroke)} RG {x:.2f} {y:.2f} {w:.2f} {h:.2f} re S")

    def _line(self, x1: float, y1: float, x2: float, y2: float, *, color: str = BORDER, line_w: float = 0.6) -> None:
        self._cmds.append(f"{line_w:.2f} w {_rgb(color)} RG {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S")

    def _text(self, x: float, y: float, text: object, *, font: str = "F1", size: float = 9.0, color: str = SLATE_TEXT) -> None:
        safe = _clean_text(text).replace("\n", " ")
        if not safe:
            return
        self._cmds.append(
            f"BT {_rgb(color)} rg /{font} {size:.2f} Tf 1 0 0 1 {x:.2f} {y:.2f} Tm ({_pdf_escape(safe)}) Tj ET"
        )

    def _badge(self, x: float, y_top: float, label: str, *, max_w: float = 110.0) -> None:
        clean = _clean_text(label).strip() or "-"
        key = clean.lower()
        bg, fg = BADGE_COLORS.get(key, ("#E2E8F0", "#334155"))
        font = "F2"
        size = 6.8
        txt_w = estimate_text_width(clean, font, size)
        bw = min(max_w, txt_w + 10.0)
        bh = 12.5
        self._rect(x, y_top - bh, bw, bh, fill=bg, stroke=None)
        disp = clean
        if txt_w + 10.0 > max_w:
            disp = wrap_text(clean, font, size, max_w - 8.0)[0]
        self._text(x + 5.0, y_top - 8.8, disp, font=font, size=size, color=fg)

    # High-level components
    def add_cover_banner(self, meta_items: list[tuple[str, str]], generated_text: str) -> None:
        banner_h = 152.0
        y_bottom = PAGE_H - banner_h
        self._rect(0, y_bottom, PAGE_W, banner_h, fill=NAVY_DARK)
        # Subtle layered geometric highlight bands
        self._rect(PAGE_W - 180, y_bottom, 180, banner_h, fill="#0B1F38")
        self._rect(PAGE_W - 95, y_bottom, 95, banner_h, fill="#0F2A47")
        # Crisp mint-to-cyan bottom accent bar
        self._rect(0, y_bottom - 4, PAGE_W * 0.58, 4, fill=TEAL)
        self._rect(PAGE_W * 0.58, y_bottom - 4, PAGE_W * 0.42, 4, fill=CYAN)

        # Brand mark square
        self._rect(MARGIN_X, PAGE_H - 56, 30, 30, fill=MINT)
        self._text(MARGIN_X + 7.5, PAGE_H - 47.5, "W", font="F2", size=17, color=NAVY_DARK)
        self._text(MARGIN_X + 40, PAGE_H - 39, "WASPA PRO", font="F2", size=13, color=WHITE)
        self._text(MARGIN_X + 40, PAGE_H - 52, "SECURITY ASSESSMENT & OSINT PLATFORM  |  v2.1", font="F1", size=7.2, color=MINT)

        # Right-side scan pill
        sid_label = f"SCAN ID: {self.scan_id[:18]}"
        sw = estimate_text_width(sid_label, "F3", 7.5) + 16
        self._rect(PAGE_W - MARGIN_X - sw, PAGE_H - 49, sw, 18, fill="#0C2A45", stroke=TEAL, line_w=0.8)
        self._text(PAGE_W - MARGIN_X - sw + 8, PAGE_H - 42.8, sid_label, font="F3", size=7.5, color=MINT)

        # Title & Subtitle (auto-sizes long titles so they never overlap subtitle)
        title_size = 17.0 if len(self.report_title) > 34 else 20.0
        title_lines = wrap_text(self.report_title, "F2", title_size, CONTENT_W - 20)
        ty = PAGE_H - 84
        for tline in title_lines[:2]:
            self._text(MARGIN_X, ty, tline, font="F2", size=title_size, color=WHITE)
            ty -= title_size + 4
        self._text(MARGIN_X, y_bottom + 28, self.report_subtitle, font="F1", size=9.2, color="#CBD5E1")
        self._text(MARGIN_X, y_bottom + 13, generated_text, font="F3", size=7.4, color="#7DD3FC")

        self.cursor_y = y_bottom - 20

        # Meta strip right beneath banner
        if meta_items:
            col_w = CONTENT_W / len(meta_items)
            strip_h = 34.0
            self._rect(MARGIN_X, self.cursor_y - strip_h, CONTENT_W, strip_h, fill=CARD_BG, stroke=BORDER, line_w=0.6)
            for idx, (lbl, val) in enumerate(meta_items):
                cx = MARGIN_X + idx * col_w
                if idx > 0:
                    self._line(cx, self.cursor_y - 6, cx, self.cursor_y - strip_h + 6, color=BORDER)
                self._text(cx + 9, self.cursor_y - 12, lbl.upper(), font="F2", size=6.2, color=MUTED_TEXT)
                v_disp = wrap_text(val, "F2", 8.2, col_w - 16)[0]
                self._text(cx + 9, self.cursor_y - 25, v_disp, font="F2", size=8.2, color=NAVY_MID)
            self.cursor_y -= strip_h + 16

    def add_kpi_cards(self, cards: list[tuple[str, str, str]]) -> None:
        """Render row of KPI cards: (label, value, accent_hex)."""
        if not cards:
            return
        card_h = 54.0
        gap = 9.0
        self._ensure_space(card_h + 10)
        card_w = (CONTENT_W - gap * (len(cards) - 1)) / len(cards)
        y_top = self.cursor_y
        for idx, (label, val, accent) in enumerate(cards):
            cx = MARGIN_X + idx * (card_w + gap)
            self._rect(cx, y_top - card_h, card_w, card_h, fill=WHITE, stroke=BORDER, line_w=0.7)
            self._rect(cx, y_top - 3.5, card_w, 3.5, fill=accent)
            val_disp = wrap_text(val, "F2", 18, card_w - 16)[0]
            self._text(cx + 10, y_top - 29, val_disp, font="F2", size=18, color=NAVY_DARK)
            lbl_disp = wrap_text(label.upper(), "F2", 6.5, card_w - 16)[0]
            self._text(cx + 10, y_top - 43, lbl_disp, font="F2", size=6.5, color=MUTED_TEXT)
        self.cursor_y -= card_h + 16

    def add_section(self, title: str, tag: str = "") -> None:
        """Render a crisp section header with left accent bar."""
        self._ensure_space(46)
        self.cursor_y -= 4
        if tag:
            self._rect(MARGIN_X, self.cursor_y - 23, 3.5, 25, fill=TEAL)
            self._text(MARGIN_X + 10, self.cursor_y - 6, tag.upper(), font="F2", size=6.8, color=TEAL)
            self._text(MARGIN_X + 10, self.cursor_y - 20, title, font="F2", size=12.5, color=NAVY_DARK)
            self._line(MARGIN_X, self.cursor_y - 27, PAGE_W - MARGIN_X, self.cursor_y - 27, color=BORDER, line_w=0.8)
            self.cursor_y -= 36
        else:
            self._rect(MARGIN_X, self.cursor_y - 14, 3.5, 16, fill=TEAL)
            self._text(MARGIN_X + 10, self.cursor_y - 11, title, font="F2", size=11.5, color=NAVY_DARK)
            self._line(MARGIN_X, self.cursor_y - 18, PAGE_W - MARGIN_X, self.cursor_y - 18, color=BORDER, line_w=0.8)
            self.cursor_y -= 26

    def add_callout(self, title: str, body: str, *, bg: str = "#EFFBF8", accent: str = TEAL) -> None:
        body_lines = wrap_text(body, "F1", 8.0, CONTENT_W - 26)
        box_h = 22.0 + len(body_lines) * 11.2
        self._ensure_space(box_h + 8)
        y_top = self.cursor_y
        self._rect(MARGIN_X, y_top - box_h, CONTENT_W, box_h, fill=bg, stroke=BORDER, line_w=0.5)
        self._rect(MARGIN_X, y_top - box_h, 3.5, box_h, fill=accent)
        self._text(MARGIN_X + 12, y_top - 13, title, font="F2", size=8.2, color=NAVY_DARK)
        ly = y_top - 24.5
        for ln in body_lines:
            self._text(MARGIN_X + 12, ly, ln, font="F1", size=8.0, color=SLATE_TEXT)
            ly -= 11.2
        self.cursor_y -= box_h + 10

    def add_bar_chart(self, title: str, items: list[tuple[str, int, str]]) -> None:
        """Render a clean horizontal vector bar chart."""
        if not items:
            return
        row_h = 18.0
        chart_h = 22.0 + len(items) * row_h + 8.0
        self._ensure_space(chart_h + 8)
        y_top = self.cursor_y
        self._rect(MARGIN_X, y_top - chart_h, CONTENT_W, chart_h, fill=CARD_BG, stroke=BORDER, line_w=0.6)
        self._text(MARGIN_X + 12, y_top - 14, title.upper(), font="F2", size=7.2, color=NAVY_MID)

        max_val = max((v for _, v, _ in items), default=1) or 1
        label_w = 110.0
        count_w = 34.0
        bar_max_w = CONTENT_W - label_w - count_w - 30.0
        ry = y_top - 32.0
        for label, count, hex_color in items:
            self._text(MARGIN_X + 12, ry, wrap_text(label, "F1", 8.0, label_w)[0], font="F1", size=8.0, color=SLATE_TEXT)
            bx = MARGIN_X + 12 + label_w
            self._rect(bx, ry - 2.0, bar_max_w, 9.5, fill="#E2ECF2")
            fill_w = max(3.0, (count / max_val) * bar_max_w) if count > 0 else 0.0
            if fill_w > 0:
                self._rect(bx, ry - 2.0, fill_w, 9.5, fill=hex_color)
            self._text(bx + bar_max_w + 8, ry, str(count), font="F2", size=8.0, color=NAVY_DARK)
            ry -= row_h

        self.cursor_y -= chart_h + 12

    def add_kv_grid(self, pairs: list[tuple[str, str]]) -> None:
        """Render a crisp 2-column key-value grid."""
        if not pairs:
            return
        rows = [pairs[i : i + 2] for i in range(0, len(pairs), 2)]
        col_w = CONTENT_W / 2.0
        for r_idx, row in enumerate(rows):
            wrapped_cells = []
            max_lines = 1
            for k, v in row:
                v_lines = wrap_text(v or "Unavailable", "F1", 8.0, col_w - 118)
                max_lines = max(max_lines, len(v_lines))
                wrapped_cells.append((k, v_lines))
            rh = max(18.0, 9.0 + max_lines * 10.6)
            self._ensure_space(rh + 2)
            bg = ZEBRA if r_idx % 2 == 1 else WHITE
            y_top = self.cursor_y
            self._rect(MARGIN_X, y_top - rh, CONTENT_W, rh, fill=bg, stroke=BORDER, line_w=0.45)
            for c_idx, (k, v_lines) in enumerate(wrapped_cells):
                cx = MARGIN_X + c_idx * col_w
                if c_idx == 1:
                    self._line(cx, y_top, cx, y_top - rh, color=BORDER, line_w=0.45)
                self._text(cx + 8, y_top - 12, k, font="F2", size=7.4, color=MUTED_TEXT)
                vy = y_top - 12
                for vl in v_lines:
                    self._text(cx + 108, vy, vl, font="F1", size=8.0, color=SLATE_TEXT)
                    vy -= 10.6
            self.cursor_y -= rh
        self.cursor_y -= 10

    def add_table(
        self,
        headers: list[str],
        rows: list[list[str]],
        col_ratios: list[float],
        *,
        badge_cols: set[int] | None = None,
        mono_cols: set[int] | None = None,
        empty_message: str = "No records observed.",
    ) -> None:
        """Render a styled zebra-striped table with wrapping, badges, and auto-repeating headers."""
        badge_set = badge_cols or set()
        mono_set = mono_cols or set()
        total_ratio = sum(col_ratios) or 1.0
        col_widths = [(r / total_ratio) * CONTENT_W for r in col_ratios]

        def _draw_header() -> None:
            hdr_h = 21.0
            self._rect(MARGIN_X, self.cursor_y - hdr_h, CONTENT_W, hdr_h, fill=NAVY_MID)
            self._rect(MARGIN_X, self.cursor_y - hdr_h, CONTENT_W, 1.5, fill=TEAL)
            hx = MARGIN_X
            for i, htxt in enumerate(headers):
                self._text(hx + 6, self.cursor_y - 13.5, htxt.upper(), font="F2", size=6.6, color=WHITE)
                hx += col_widths[i]
            self.cursor_y -= hdr_h

        self._ensure_space(40)
        _draw_header()

        if not rows:
            self._rect(MARGIN_X, self.cursor_y - 22, CONTENT_W, 22, fill=ZEBRA, stroke=BORDER, line_w=0.45)
            self._text(MARGIN_X + 8, self.cursor_y - 14, empty_message, font="F1", size=8.0, color=MUTED_TEXT)
            self.cursor_y -= 32
            return

        for r_idx, row in enumerate(rows):
            wrapped_cols: list[list[str]] = []
            max_lines = 1
            for c_idx in range(len(headers)):
                val = row[c_idx] if c_idx < len(row) else ""
                if c_idx in badge_set:
                    wrapped_cols.append([str(val or "-")])
                else:
                    font = "F3" if c_idx in mono_set else "F1"
                    size = 7.0 if c_idx in mono_set else 7.6
                    lines = wrap_text(val, font, size, col_widths[c_idx] - 11.0)[:5]
                    wrapped_cols.append(lines)
                    max_lines = max(max_lines, len(lines))

            row_h = max(18.5, 8.0 + max_lines * 9.8)
            if self._ensure_space(row_h + 4):
                _draw_header()

            y_top = self.cursor_y
            bg = ZEBRA if r_idx % 2 == 1 else WHITE
            self._rect(MARGIN_X, y_top - row_h, CONTENT_W, row_h, fill=bg, stroke=BORDER, line_w=0.4)

            cx = MARGIN_X
            for c_idx, lines in enumerate(wrapped_cols):
                if c_idx in badge_set:
                    self._badge(cx + 5, y_top - 3.0, lines[0], max_w=col_widths[c_idx] - 8.0)
                else:
                    font = "F3" if c_idx in mono_set else "F1"
                    size = 7.0 if c_idx in mono_set else 7.6
                    ly = y_top - 11.2
                    for ln in lines:
                        self._text(cx + 6, ly, ln, font=font, size=size, color=NAVY_SOFT if c_idx in mono_set else SLATE_TEXT)
                        ly -= 9.8
                cx += col_widths[c_idx]
            self.cursor_y -= row_h

        self.cursor_y -= 12

    def add_bullets(self, items: list[str], *, color: str = SLATE_TEXT) -> None:
        for item in items:
            lines = wrap_text(item, "F1", 8.0, CONTENT_W - 18)
            h = len(lines) * 10.8 + 3
            self._ensure_space(h + 2)
            self._rect(MARGIN_X + 3, self.cursor_y - 7.5, 3.5, 3.5, fill=TEAL)
            ly = self.cursor_y - 9.0
            for ln in lines:
                self._text(MARGIN_X + 12, ly, ln, font="F1", size=8.0, color=color)
                ly -= 10.8
            self.cursor_y -= h
        self.cursor_y -= 8

    def render(self) -> bytes:
        """Finalize running footers and serialize a valid PDF 1.4 byte stream."""
        total = len(self.pages)
        for idx, page in enumerate(self.pages, start=1):
            # Clean running footer
            page.commands.append(
                f"0.60 w {_rgb(BORDER)} RG {MARGIN_X:.2f} {FOOTER_Y + 12:.2f} m {PAGE_W - MARGIN_X:.2f} {FOOTER_Y + 12:.2f} l S"
            )
            left_ft = "WASPA Pro v2.1  |  Evidence-Driven Security Assessment Report  |  Handle as Confidential"
            right_ft = f"Page {idx} of {total}"
            rw = estimate_text_width(right_ft, "F2", 7.4)
            page.commands.append(
                f"BT {_rgb(MUTED_TEXT)} rg /F1 7.20 Tf 1 0 0 1 {MARGIN_X:.2f} {FOOTER_Y:.2f} Tm ({_pdf_escape(left_ft)}) Tj ET"
            )
            page.commands.append(
                f"BT {_rgb(NAVY_MID)} rg /F2 7.40 Tf 1 0 0 1 {PAGE_W - MARGIN_X - rw:.2f} {FOOTER_Y:.2f} Tm ({_pdf_escape(right_ft)}) Tj ET"
            )

        # PDF objects: 1=Catalog, 2=Pages, 3=Helvetica, 4=Helvetica-Bold, 5=Courier
        page_ids = [6 + i * 2 for i in range(total)]
        kids = " ".join(f"{pid} 0 R" for pid in page_ids)
        objects: list[bytes] = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            f"<< /Type /Pages /Kids [ {kids} ] /Count {total} >>".encode("ascii"),
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
        ]

        for idx, page in enumerate(self.pages):
            content_id = 7 + idx * 2
            stream_bytes = "\n".join(page.commands).encode("ascii", errors="replace")
            page_obj = (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.0f} {PAGE_H:.0f}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_id} 0 R >>"
            ).encode("ascii")
            content_obj = (
                f"<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
                + stream_bytes
                + b"\nendstream"
            )
            objects.append(page_obj)
            objects.append(content_obj)

        buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for obj_num, body in enumerate(objects, start=1):
            offsets.append(len(buf))
            buf.extend(f"{obj_num} 0 obj\n".encode("ascii"))
            buf.extend(body)
            buf.extend(b"\nendobj\n")

        xref_offset = len(buf)
        buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        buf.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        buf.extend(
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_offset}\n%%EOF\n".encode("ascii")
        )
        return bytes(buf)
