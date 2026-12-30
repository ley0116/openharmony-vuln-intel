"""P0–P3 external routing. All effects require an explicitly selected channel."""

import hashlib
import json
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime
from itertools import zip_longest
from urllib.parse import urlsplit

import requests

import notify
import storage
from collect import issues
from screen import chromium_only

CHROME_BATCH = "Chromium/ArkWeb 上游批次预警"


def corrections(db, current, checks, cves, nvd):
    """Only positive withdrawal evidence can retire an earlier immediate alert."""
    sent = {r[0] for r in db.execute("SELECT DISTINCT id FROM open_alerts")}
    absent = sent.difference(current)
    if not absent:
        return []
    results = defaultdict(set)
    for h in checks:
        if h["id"] in absent:
            results[h["id"]].add(h["result"])
    changes = []
    for i in sorted(absent):
        rejected = cves.get(i, {}).get("state") == "REJECTED" or (
            i not in cves and nvd.get(i, {}).get("status") == "Rejected"
        )
        if not rejected and results[i] != {"平台不适用"}:
            continue
        row = db.execute("SELECT record FROM vulnerabilities WHERE id=?", (i,)).fetchone()
        if not row:
            continue
        t = json.loads(row[0])
        reason = "公开编号已撤销" if rejected else "现存规则均明确排除平台，请复核此前记录"
        t.update(
            priority="P3",
            group="已拒绝" if rejected else "平台不适用",
            reason=reason,
            possible=[],
            branches=[],
            active_branches=[],
            passive_branches=[],
            version_hits=[],
            ranges=[],
            level="未评级",
            desc=reason,
            status="REJECTED" if rejected else "平台不适用",
        )
        changes.append(t)
    return changes


def fingerprint(t, *, legacy_blank=False):
    # Order of source arrival and fetch timestamps do not change a notification.
    trail = sorted((x["id"], x["state"]) for x in t.get("related_issues", []))
    key = [
        notify.fingerprint(t, legacy_blank=legacy_blank),
        t["priority"],
        t.get("reason"),
        trail,
        sorted(t.get("uncertain", [])),
    ]
    return hashlib.sha256(storage.pack(key).encode()).hexdigest()


def safe_label(x, n=260):
    return " ".join(str(x or "").split())[:n]


def summary(kind, items):
    counts = Counter(t["group"] for t in items)
    levels = Counter(t["level"] for t in items)
    lines = [
        f"OpenHarmony · {kind} · {len(items)} 条",
        " / ".join(f"{k} {v}" for k, v in counts.items()),
        " / ".join(f"{k} {v}" for k, v in levels.items()),
    ]
    for t in items[:10]:
        lines.append(
            f"{t['priority']}  {t['id']}  {t['level']}  " + safe_label("、".join(t["repos"]), 42)
        )
    if len(items) > 10:
        lines.append(f"另有 {len(items) - 10} 条，详见本地看板和投递明细。")
    lines.extend(["公开情报初筛，需复核版本和配置。", items[0]["links"][0]])
    return "\n".join(lines)


def card(kind, items):
    t = items[0]
    many = kind in ("月报", "合并", "P2 摘要", CHROME_BATCH)

    def plain(s):
        return {"tag": "plain_text", "content": str(s)}

    def div(s):
        return {"tag": "div", "text": plain(s)}

    def column(x):
        return {"tag": "column", "width": "weighted", "weight": 1, "elements": [div(x)]}

    def pair(x, y):
        return {"tag": "column_set", "columns": [column(x), column(y)]}

    def br(b):
        return "、".join(s.removeprefix("OpenHarmony-") for s in b) or "无"

    def button(label, url):
        return {
            "tag": "button",
            "text": plain(label),
            "type": "default",
            "behaviors": [{"type": "open_url", "default_url": url}],
        }

    elements = []
    color = "blue" if many else {"致命": "red", "高危": "orange"}.get(t["level"], "wathet")
    if many:
        title = f"OpenHarmony · {kind} · {len(items)} 条"
        if kind == "月报":
            title += " · " + t["date"][:7]
        s = summary(kind, items).splitlines()
        elements.append(div("\n".join(s[1:3])))
        details = div("\n".join(s[3:-2]))
        if kind == "P2 摘要":
            elements.append(
                {
                    "tag": "collapsible_panel",
                    "expanded": False,
                    "header": {"title": plain("查看候选编号")},
                    "elements": [details],
                }
            )
        else:
            elements.append(details)
    else:
        title = (
            "OpenHarmony · "
            + kind
            + " · "
            + t["id"]
            + " · "
            + t["level"]
            + " "
            + str(t.get("score") or "")
        )
        status = t.get("status") or ("无 CVE 的社区线索" if not t["id"].startswith("CVE-") else "待核")
        elements += [
            div(status + "　" + t.get("reason", "")),
            pair(
                "涉及组件\n" + safe_label("、".join(t["repos"]), 150), "官方列明\n" + br(t["branches"])
            ),
            pair(
                "主动期上游线索\n" + br(t.get("active_branches", [])),
                "被动期上游线索\n" + br(t.get("passive_branches", [])),
            ),
            div(safe_label(t["desc"])),
        ]
        if t.get("version_hits"):
            elements.append(div("版本　" + safe_label(" / ".join(t["version_hits"]), 270)))
        if t.get("ranges"):
            elements.append(div("依据　" + safe_label(t["ranges"][0], 250)))
        if t.get("related_issues"):
            elements.append(
                div(
                    "社区记录　"
                    + safe_label(" / ".join(x["id"] + " " + x["state"] for x in t["related_issues"][:3]))
                )
            )
    elements.append(div("仅作公开情报与版本初筛，补丁、配置和产品影响待核对。"))
    urls = [("参考来源", t["links"][0])]
    if not many:
        if t.get("version_source"):
            urls.append(("查看声明", t["version_source"]))
        if t.get("related_issues"):
            urls.append(("查看社区记录", t["related_issues"][0]["url"]))
    for label, url in urls:
        if urlsplit(url).scheme == "https" and len(url) < 1024:
            elements.append(button(label, url))
    return {
        "schema": "2.0",
        "header": {"title": plain(title), "template": color},
        "body": {"elements": elements},
    }


def plan(batches, channel):
    announcements, withdrawals, alerts = [], [], []
    months = defaultdict(list)
    singles = defaultdict(list)
    browser = []
    for kind, t in batches:
        if kind == "状态撤销":
            withdrawals.append((kind, [t]))
        elif kind == "P0" and t["group"] == "维护分支公告":
            months[t["date"][:7]].append(t)
        elif kind == "P1" and chromium_only(t):
            browser.append(t)
        else:
            singles[kind].append(t)
    for _, group in sorted(months.items(), reverse=True):
        if len(group) > 5:
            announcements.append(("月报", group))
        else:
            singles["P0"].extend(group)
    if len(browser) > 3:
        alerts.append((CHROME_BATCH, browser))
    else:
        singles["P1"].extend(browser)
    for kind, queue in (("P0", announcements), ("P1", alerts)):
        rows = singles[kind]
        rows.sort(key=lambda t: t["level"] not in ("致命", "高危"))
        if channel == "qq" and len(rows) > 3:
            queue.extend(("合并", rows[j : j + 10]) for j in range(0, len(rows), 10))
        else:
            queue.extend((kind, [t]) for t in rows)
    # Apply the shared limit after interleaving. A sole remaining slot goes to P0.
    turns = zip_longest(announcements, withdrawals, alerts)
    return [batch for turn in turns for batch in turn if batch is not None]


def deliver(db, records, channel, degraded=False, limit=30, now=None, transport=None):
    if channel not in ("feishu", "qq"):
        raise ValueError("仅支持飞书、QQ")
    send = transport or notify.send
    now = now or datetime.now().astimezone()
    today = now.date().isoformat()
    channel_state = db.execute("SELECT * FROM channels WHERE name=?", (channel,)).fetchone()
    earlier = {row["id"]: row for row in db.execute("SELECT * FROM routing WHERE channel=?", (channel,))}
    alerted = {r[0] for r in db.execute("SELECT id FROM open_alerts WHERE channel=?", (channel,))}
    current = {x["id"]: x for x in records}
    prepared = {i: fingerprint(t) for i, t in current.items()}

    def ack(t, sent):
        i = t["id"]
        db.execute(
            "INSERT OR REPLACE INTO routing VALUES(?,?,?,?,?)",
            (channel, i, prepared[i], t["priority"], int(sent)),
        )
        db.execute("DELETE FROM digest_queue WHERE channel=? AND id=?", (channel, i))
        if sent and t["priority"] in ("P0", "P1"):
            db.execute("INSERT OR IGNORE INTO open_alerts VALUES(?,?)", (channel, i))
        elif sent and t["priority"] == "P3":
            db.execute("DELETE FROM open_alerts WHERE channel=? AND id=?", (channel, i))

    immediate = []
    with db:
        if not channel_state:
            db.execute("INSERT INTO channels(name,baseline_at) VALUES(?,?)", (channel, now.timestamp()))
            for t in records:
                ack(t, False)
            return {"baseline": True, "batches": 0, "records": 0}
        for i, t in current.items():
            previous = earlier.get(i)
            if previous and notify.unchanged(t, previous["fingerprint"], prepared[i], fingerprint):
                continue
            if previous and degraded and t["group"] != "已拒绝":
                continue
            if t["priority"] in ("P0", "P1"):
                immediate.append((t["priority"], t))
            elif (
                t["priority"] == "P3"
                and i in alerted
                and t["group"] in ("已拒绝", "平台不适用")
            ):
                immediate.append(("状态撤销", t))
            else:
                ack(t, False)
                if t["priority"] == "P2":
                    db.execute(
                        "INSERT OR IGNORE INTO digest_queue VALUES(?,?,?)", (channel, i, now.timestamp())
                    )
    work = plan(immediate, channel)
    # A scheduled digest has its own slot. No kernel event spends an immediate-alert slot.
    if len(work) > limit:
        issues.append(channel + " 即时批次达到限额，余项下轮重试")
    work = work[:limit]
    if not degraded and now.hour >= 18 and channel_state["digest_day"] != today:
        pending = [
            current[r[0]]
            for r in db.execute(
                "SELECT id FROM digest_queue WHERE channel=? ORDER BY added_at", (channel,)
            )
            if r[0] in current and current[r[0]]["priority"] == "P2"
        ]
        if pending:
            work.append(("P2 摘要", pending))
    done = n = 0
    for pos, (kind, items) in enumerate(work):
        if pos and not transport:
            time.sleep(1)
        if channel == "feishu":
            payload = card(kind, items)
        elif kind in ("月报", "合并", "P2 摘要", CHROME_BATCH):
            payload = summary(kind, items)
        else:
            t = items[0]
            payload = notify.message(t, kind) + "\n" + t.get("reason", "")
            if t.get("ranges"):
                payload += "\n依据  " + safe_label(t["ranges"][0])
            if t.get("related_issues"):
                payload += (
                    "\n社区进度  "
                    + t["related_issues"][0]["state"]
                    + " "
                    + t["related_issues"][0]["url"]
                )
        batch = uuid.uuid4().hex
        start = time.time()
        try:
            send(channel, payload)
        except (
            ValueError,
            KeyError,
            requests.RequestException,
            AttributeError,
            TypeError,
            OSError,
        ) as exc:
            with db:
                storage.log_send(db, channel, batch, kind, items, start, None, type(exc).__name__)
            issues.append(channel + " 外发失败，未推进该批次 " + type(exc).__name__)
            if isinstance(exc, notify.BatchRejected):
                continue
            if (
                isinstance(exc, requests.HTTPError)
                and exc.response is not None
                and exc.response.status_code in (413, 422)
            ):
                continue
            break
        with db:
            storage.log_send(db, channel, batch, kind, items, start, time.time())
            for t in items:
                ack(t, True)
            if kind == "P2 摘要":
                db.execute("UPDATE channels SET digest_day=? WHERE name=?", (today, channel))
        done += 1
        n += len(items)
    return {"baseline": False, "batches": done, "records": n}
