"""Check relative destinations and explicitly named anchors in tracked reading material."""

import subprocess
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlsplit

import markdown


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.names = set()
        self.links = []

    def handle_starttag(self, tag, attrs):
        item = dict(attrs)
        for field in ("id", "name") if tag == "a" else ("id",):
            if item.get(field):
                self.names.add(item[field])
        for field in ("href", "src"):
            if field in item:
                self.links.append(item[field] or "")


def check(root):
    tracked = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    files = {name for name in tracked if name}
    pages = {}
    for name in sorted(files):
        source = root / name
        # The dashboard template links to runtime exports, checked separately by verify.py.
        if name == "dashboard.html" or source.suffix not in (".md", ".html"):
            continue
        data = source.read_text(encoding="utf-8-sig")
        if source.suffix == ".md":
            data = markdown.markdown(data, extensions=["tables", "fenced_code", "sane_lists"])
        parser = Links()
        parser.feed(data)
        parser.close()
        pages[name] = parser

    failures = []
    checked = 0
    for name, page in pages.items():
        for href in page.links:
            link = urlsplit(href)
            if link.scheme or link.netloc:
                continue
            checked += 1
            target = root / name
            if link.path:
                target = target.parent / unquote(link.path)
            try:
                relative = target.resolve().relative_to(root).as_posix()
            except ValueError:
                relative = ""
            anchor = unquote(link.fragment)
            if (
                not href or relative not in files or not target.is_file()
                or anchor and (relative not in pages or anchor not in pages[relative].names)
            ):
                failures.append(f"{name} -> {href}")
    if failures:
        raise SystemExit("Broken repository links or anchors:\n" + "\n".join(failures))
    print(f"Verified {checked} relative links in {len(pages)} tracked documents")


if __name__ == "__main__":
    check(Path(__file__).resolve().parent.parent)
