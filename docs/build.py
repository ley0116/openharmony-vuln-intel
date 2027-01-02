"""Refresh the static reading pages after changing the Markdown sources.
Install the pinned Markdown wheel from .github/docs.lock.
"""

import argparse
import html
import re
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parent.parent
PAGES = {
    "调研与首轮验证报告": ("调研与首轮验证报告", "调研报告", "01", "12 月 28 日  /  首轮数据"),
    "增量核验": ("增量核验", "增量核验", "02", "12 月 29 日  /  两次快照对照"),
    "README": ("使用说明", "使用说明", "03", "Linux v2.3  /  Windows v2.1"),
    "系统设计与演进验收报告": (
        "系统设计与演进验收报告",
        "演进验收",
        "04",
        "v2.1 历史实测  /  v2.3 正式版与后续源码",
    ),
}
CSS = (ROOT / "docs" / "reading.css").read_text(encoding="utf8")


def build(src, output, label, num, subtitle):
    data = (ROOT / (src + ".md")).read_text(encoding="utf-8-sig")
    for name, (dest, *_) in PAGES.items():
        data = data.replace("](" + name + ".md)", "](" + dest + ".html)")
    text = markdown.markdown(data, extensions=["tables", "fenced_code", "sane_lists"])
    title = re.search(r"<h1>(.*?)</h1>", text)[1]
    text = re.sub("<h1>.*?</h1>", "", text, count=1)
    heads = re.findall(r"<h2>(.*?)</h2>", text)
    toc = []
    for k, h in enumerate(heads, 1):
        text = text.replace("<h2>" + h + "</h2>", f'<h2 id="part{k}">{h}</h2>', 1)
        short = re.sub(r"^\d+\s*", "", h)
        toc.append(f'<a href="#part{k}"><span>{k:02d}</span>{short}</a>')
    text = text.replace("<table>", '<div class="table" tabindex="0"><table>').replace(
        "</table>", "</table></div>"
    )
    text = text.replace(
        '<a href="https://', '<a target="_blank" rel="noopener noreferrer" href="https://'
    )
    nav = "".join(
        f'<a class="{"active" if key == src else ""}" href="{p[0]}.html">{p[1]}</a>'
        for key, p in PAGES.items()
    )
    page = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style>{CSS}</style></head>
<body id="top">
<header><div><strong>OpenHarmony <span>·</span> 公开漏洞情报</strong><nav>{nav}<a class="view" href="http://127.0.0.1:8765/">本机看板 ↗</a></nav></div></header>
<main>
<aside><small>本页目录</small>{"".join(toc)}
<div class="actions"><a href="{src}.md">Markdown 原稿</a><button onclick="window.print()">打印本页</button></div></aside>
<article>
<div class="head"><div class="meta">{num}　/　{label}　　 {subtitle}</div><h1>{title}</h1></div>
{text}
<footer><a href="#top">返回顶部 ↑</a><a href="http://127.0.0.1:8765/">进入已启动的本机看板 ↗</a></footer>
</article></main></body></html>"""
    return page


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="仅核对生成内容，不写文件")
    args = parser.parse_args()
    mismatches = []
    for key, spec in PAGES.items():
        path = ROOT / (spec[0] + ".html")
        page = build(key, *spec)
        if args.check:
            if not path.is_file() or path.read_text(encoding="utf8") != page:
                mismatches.append(path.name)
        else:
            # These four checked-in files historically use CRLF on every platform.
            path.write_text(page, encoding="utf8", newline="\r\n")
    if mismatches:
        raise SystemExit("Run python docs/build.py to update: " + ", ".join(mismatches))
    print(f"{'Verified' if args.check else 'Generated'} {len(PAGES)} reading pages")


if __name__ == "__main__":
    main()
