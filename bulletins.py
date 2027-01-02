"""Bilingual public advisory comparison and deduplicated HyperKitty history."""

import html
import re
from collections import defaultdict
from datetime import date

from collect import parallel
from gitcode_watch import codes
from sources import resource
from supplement import mail

ROOT = "https://lists.openatom.io/hyperkitty/"
LIST = "security@openharmony.io/"
EN = "https://raw.gitcode.com/openharmony/security/raw/master/en/security-disclosure/"


def bilingual(pages, offline, quick=False):
    index = resource("english", EN + "README.md", offline, 900) or ""
    months = set(re.findall(r"/(\d{4}-\d\d)\.md", index))
    all_months = sorted(months | set(pages), reverse=True)

    def compare(m):
        cn = pages.get(m, {}).get("body", "")
        url = EN + m[:4] + "/" + m + ".md"
        body = (
            (
                resource(
                    "english",
                    url,
                    offline or (quick and m not in all_months[:2]),
                    900 if m in all_months[:2] else 604800,
                )
                or ""
            )
            if m in months
            else ""
        )
        a, b = set(codes(cn)), set(codes(body))
        return {
            "month": m,
            "zh": len(a),
            "en": len(b),
            "only_zh": sorted(a - b) if b else [],
            "only_en": sorted(b - a),
            "status": "英文版缺失或未读"
            if not b
            else "中文版缺失或未读"
            if not a
            else "一致"
            if a == b
            else "编号差异",
            "url": url,
        }

    return parallel(compare, all_months)


def align_mail(letters, rows):
    """Reconcile flattened bulletin tables, including older caches that retain only IDs."""
    official = defaultdict(set)
    scores = defaultdict(dict)
    for row in rows:
        key, month = row["id"], row["month"]
        official[month].add(key)
        if row["kind"] == "第三方" and key.startswith("CVE-") and row["score"]:
            scores[month][key] = row["score"].split(".")[0]

    def align(item):
        # HyperKitty may join adjacent CVE and CVSS cells, e.g. CVE-2023-71047.3.
        # A long CVE alone is legitimate. Require the entire third-party table
        # to agree with the dated bulletin and never override a listed ID.
        title = item.get("title") or ""
        m = re.search(r"(?:(\d{4})年)?(\d{1,2})月(?:提前披露)?安全公告", title)
        if not m:
            return item
        raw_date = item.get("date") or ""
        found = re.search(r"(?<!\d)(20\d{2})(?!\d)", raw_date)
        year = m[1] or (found[1] if found else "")
        if not year:
            return item
        mm = int(m[2])
        month = f"{year}-{mm:02d}"
        if not m[1] and month not in scores and mm == 12:
            prev_month = f"{int(year) - 1}-12"
            if prev_month in scores and re.search(r"\bJan\b|^\s*20\d{2}-01(?:\b|-)", raw_date, re.I):
                month = prev_month
        expected = scores.get(month, {})
        ids = set(item["ids"])
        extras = {i for i in ids - official[month] if i.startswith("CVE-")}
        if len(extras) < 2 or extras.intersection(codes(title)):
            return item
        fixes = {i + n: i for i, n in expected.items() if n.isdigit() and i not in ids}
        if not extras.issubset(fixes):
            return item
        aligned = (ids - extras) | {fixes[i] for i in extras}
        if not expected.keys() <= aligned or len(aligned) != len(ids):
            return item
        return dict(item, ids=sorted(aligned))

    return [align(item) for item in letters]


def archive(offline, quick=False, as_of=None):
    letters = mail(offline)

    def thread_id(url):
        m = re.search(r"/(?:thread|message)/([\w-]+)", url)
        return m[1] if m else url

    data = {thread_id(x["link"]): x for x in letters}
    url = ROOT + "api/list/" + LIST + "threads/?limit=100"
    for _ in range(20):
        doc = resource("hyperkitty", url, offline, 900, "json")
        if not isinstance(doc, dict):
            break
        for row in doc.get("results", []):
            tid = row["thread_id"]
            title = html.unescape(row["subject"])
            data.setdefault(
                tid,
                {
                    "title": title,
                    "link": ROOT + "list/" + LIST + "thread/" + tid + "/",
                    "date": row["date_active"],
                    "ids": codes(title),
                },
            )
        url = doc.get("next")
        if not url or not url.startswith(ROOT + "api/list/" + LIST + "threads/"):
            break
    today = as_of or date.today()
    start = 2022 * 12 + 4
    end = today.year * 12 + today.month - 1

    def monthly(n):
        year, mm = divmod(n, 12)
        link = ROOT + f"list/{LIST}{year}/{mm + 1:02d}/"
        body = (
            resource(
                "hyperkitty", link, offline or (quick and n < end - 1), 900 if n >= end - 1 else 604800
            )
            or ""
        )
        links = re.findall(
            r'href="[^"]*/thread/([\w-]+)/"\s+class="thread-title">(.*?)</a>', body, re.DOTALL
        )
        for tid, tag in links:
            title = " ".join(html.unescape(re.sub("<[^>]+>", "", tag)).split())
            data.setdefault(
                tid,
                {
                    "title": title,
                    "link": ROOT + "list/" + LIST + "thread/" + tid + "/",
                    "date": f"{year}-{mm + 1:02d}",
                    "ids": codes(title),
                },
            )
        status = (
            "有线程"
            if links
            else "页面明确为空"
            if "no email threads could be found" in body.lower()
            else "未核实"
        )
        return {"month": f"{year}-{mm + 1:02d}", "status": status, "count": len(links), "url": link}

    months = parallel(monthly, range(end, start - 1, -1))

    def add_codes(pair):
        tid, item = pair
        if not re.fullmatch("[A-Z0-9]+", tid):
            return
        url = ROOT + "api/list/" + LIST + "email/" + tid + "/"
        body = resource("mailtext", url, offline or quick, 604800, "json")
        if isinstance(body, dict):
            item["ids"] = sorted(set(item["ids"]) | set(codes(body.get("content", ""))))

    parallel(add_codes, list(data.items()))
    return list(data.values()), months
