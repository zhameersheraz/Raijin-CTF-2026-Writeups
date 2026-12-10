#!/usr/bin/env python3
"""Convert the write-up pages of the site into markdown for GitHub.

The site is the published thing and it stays the published thing. This turns
each page into a markdown file under writeups/<Category>/, so the repository
is readable on GitHub without opening a rendered page, and the category
folders make the catalogue navigable by hand.

    python tools/html_to_md.py

It reads site/writeups/*.html and writes writeups/<Category>/<slug>.md. The
markdown is generated, not written by hand: edit the site and run this again.
"""

from __future__ import annotations

import html
import re
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
OUT = ROOT / "writeups"
LIVE = "https://raijin-ctf-2026-writeups.pages.dev"

# The page chrome that is not part of the write-up.
CHROME_CLASSES = {"solo", "eyebrow", "crumb", "meta-grid", "page-head", "wrap-page", "top"}
# A decorative line the page builder puts at the end of every article.
TAGLINE = re.compile(r"^\s*thunder\.?\s+lightning\.?\s+fury\.?\s*$", re.I)


class WriteupParser(HTMLParser):
    """Pull the write-up out of one page and lay it out as markdown blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.blocks: list[str] = []
        self.meta: dict[str, str] = {}
        self.title = ""

        self.in_article = False
        self.skip_depth = 0

        self.buf: list[str] = []
        self.block: str | None = None
        self.list_stack: list[list[str]] = []
        self.list_kind: list[str] = []
        self.pre: list[str] | None = None
        self.pre_label = ""
        self.quote: list[str] | None = None
        self.figure: dict | None = None
        self.spoiler: list[str] | None = None
        self.button_depth = 0
        self.after_list = False
        self.link = ""

    # -- helpers ---------------------------------------------------------
    def _push(self, block: str) -> None:
        self.blocks.append(block)
        self.after_list = False

    def _flush(self) -> None:
        text = re.sub(r"\s+", " ", "".join(self.buf)).strip()
        self.buf = []
        if not text:
            return
        if self.block == "p":
            if TAGLINE.match(text):
                return
            self._append_paragraph(text)
        elif self.block == "h2":
            self._push(f"## {text}")
        elif self.block == "h3":
            self._push(f"### {text}")
        elif self.block == "li":
            if self.list_stack:
                self.list_stack[-1].append(text)
        elif self.block == "quote":
            if self.quote is not None:
                self.quote.append(text)
        elif self.block == "figcaption":
            if self.figure is not None:
                self.figure["caption"] = text

    def _append_paragraph(self, text: str) -> None:
        # The page builder sometimes breaks a sentence in half and puts the
        # rest in a paragraph after the list. Put it back on the item.
        if self.after_list and self.blocks:
            last = self.blocks[-1]
            if last.startswith("- ") and last[-1] not in ".:!?" and text[:1].islower():
                self.blocks[-1] = last + " " + text
                return
        self._push(text)

    def _flush_lists(self) -> None:
        while self.list_stack:
            items = self.list_stack.pop()
            kind = self.list_kind.pop() if self.list_kind else "ul"
            for i, item in enumerate(items):
                marker = "-" if kind == "ul" else f"{i + 1}."
                self.blocks.append(f"{marker} {item}")
            self.after_list = True

    # -- parser ----------------------------------------------------------
    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = set((a.get("class") or "").split())

        if tag == "article":
            self.in_article = True
            return
        if not self.in_article:
            return

        if self.skip_depth:
            self.skip_depth += 1
            return

        if tag in CHROME_CLASSES:
            self.skip_depth = 1
            return

        if tag == "button":
            # The click to reveal labels. The flag itself is read separately.
            self.button_depth += 1
            return

        if tag in ("h2", "h3", "p", "li", "figcaption"):
            self._flush()
            self.block = tag
            self.buf = []
        elif tag == "blockquote":
            self._flush()
            self.quote = []
            self.block = "quote"
            self.buf = []
        elif tag == "pre":
            self._flush()
            self.pre = []
            self.pre_label = a.get("data-label") or ""
            self.block = None
        elif tag in ("ul", "ol"):
            self._flush()
            self.list_stack.append([])
            self.list_kind.append(tag)
        elif tag == "figure":
            self._flush()
            self.figure = {"src": "", "alt": "", "caption": ""}
        elif tag == "img" and self.figure is not None:
            self.figure["src"] = a.get("src") or ""
            self.figure["alt"] = a.get("alt") or ""
        elif tag == "div" and "spoiler" in cls:
            self._flush()
            self.spoiler = []
        elif tag == "hr":
            self._flush()
            self._push("---")
        elif tag == "code":
            self.buf.append("`")
        elif tag in ("strong", "b"):
            self.buf.append("**")
        elif tag in ("em", "i"):
            self.buf.append("*")
        elif tag == "a":
            self.buf.append("[")
            self.link = a.get("href") or ""
        elif tag == "br":
            self.buf.append("  \n")

    def handle_endtag(self, tag):
        if tag == "article":
            self.in_article = False
            return
        if not self.in_article:
            return
        if self.skip_depth:
            self.skip_depth -= 1
            return

        if tag == "button":
            self.button_depth = max(0, self.button_depth - 1)
            return

        if tag in ("h2", "h3", "p", "li", "figcaption", "blockquote"):
            self._flush()
            self.block = None
            if tag == "blockquote" and self.quote is not None:
                for line in self.quote:
                    self._push(f"> {line}")
                self.quote = None
        elif tag == "pre":
            if self.pre is not None:
                code = "".join(self.pre).strip("\n")
                self._push(f"```console\n{code}\n```")
                self.pre = None
        elif tag in ("ul", "ol"):
            self._flush_lists()
        elif tag == "figure":
            if self.figure and self.figure["src"]:
                src = self.figure["src"].replace("../assets/", "../../site/assets/")
                alt = self.figure["alt"] or ""
                self._push(f"![{alt}]({src})")
                if self.figure["caption"]:
                    self._push(f"*{self.figure['caption']}*")
            self.figure = None
        elif tag == "div" and self.spoiler is not None:
            flag = "".join(self.spoiler).strip()
            if flag:
                self._push(f"```\n{flag}\n```")
            self.spoiler = None
        elif tag == "code":
            self.buf.append("`")
        elif tag in ("strong", "b"):
            self.buf.append("**")
        elif tag in ("em", "i"):
            self.buf.append("*")
        elif tag == "a":
            self.buf.append(f"]({self.link})" if self.link else "]")
            self.link = ""

    def handle_data(self, data):
        if self.pre is not None:
            self.pre.append(data)
            return
        if self.button_depth:
            # The click to reveal label. The flag itself is read separately.
            return
        if self.spoiler is not None:
            self.spoiler.append(data)
            return
        if self.skip_depth:
            return
        if self.in_article or self.block:
            self.buf.append(data)

    # -- the pieces the page head hands over ------------------------------
    def read_head(self, source: str) -> None:
        m = re.search(r"<h1>(.*?)</h1>", source, re.S)
        if m:
            self.title = html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip()
        m = re.search(r'<p class="eyebrow">(.*?)</p>', source, re.S)
        if m:
            parts = [html.unescape(re.sub(r"<[^>]+>", "", p)).strip()
                     for p in m.group(1).split("&middot;")]
            for key, value in zip(["category", "difficulty", "points"], parts):
                self.meta[key] = value
        m = re.search(r'<div><span>Author / Team</span><b>(.*?)</b></div>', source, re.S)
        if m:
            self.meta["author"] = html.unescape(re.sub(r"<[^>]+>", "", m.group(1))).strip()
        m = re.search(r"<p><code>Author:\s*(.*?)</code></p>", source, re.S)
        if m:
            self.meta["challenge_author"] = html.unescape(
                re.sub(r"<[^>]+>", "", m.group(1))).strip()


def convert() -> int:
    src_dir = SITE / "writeups"
    files = sorted(src_dir.glob("*.html"))
    if not files:
        raise SystemExit(f"no write-ups found in {src_dir}")

    OUT.mkdir(exist_ok=True)
    written = 0
    for path in files:
        source = path.read_text(encoding="utf-8")
        parser = WriteupParser()
        parser.read_head(source)
        parser.feed(source)
        parser.close()

        title = parser.title or path.stem.replace("-", " ").title()
        category = parser.meta.get("category") or "Other"
        slug = path.stem
        points = re.sub(r"\s*points?\s*$", "", parser.meta.get("points", ""))

        header = [
            "---",
            f'title: "{title}"',
            'ctf: "RAIJIN CTF 2026"',
            f'category: "{category}"',
            f'difficulty: "{parser.meta.get("difficulty", "")}"',
            f'points: "{points}"',
        ]
        if parser.meta.get("author"):
            header.append(f'author: "{parser.meta["author"]}"')
        if parser.meta.get("challenge_author"):
            header.append(f'challenge_author: "{parser.meta["challenge_author"]}"')
        header.append(f'source: "{LIVE}/writeups/{slug}"')
        header.append("---")
        header.append("")
        header.append(f"# {title}")
        header.append("")
        header.append(
            f"[Read this on the live site]({LIVE}/writeups/{slug}) "
            f"· [All write-ups]({LIVE}/#index)"
        )
        header.append("")

        body = "\n\n".join(b for b in parser.blocks if b.strip())
        folder = OUT / category
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{slug}.md").write_text(
            "\n".join(header) + "\n" + body + "\n", encoding="utf-8"
        )
        written += 1

    print(f"{written} write-ups written to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(convert())
