"""Offline routing demonstration. Writes no real acknowledgements or checkpoints."""

import time
from collections import Counter
from datetime import datetime
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

import routing
import storage
from collect import BASE, OUT, dump, load, save


def simulate(rows):
    official = [r for r in rows if r["group"] == "维护分支公告" and r["priority"] == "P0"]
    months = Counter(t["date"][:7] for t in official)
    month = next(m for m, n in months.items() if n > 5)
    batch = [t for t in official if t["date"].startswith(month)]
    single = next(
        (t for t in official if t not in batch and t["level"] == "高危" and t["kind"] == "自身"),
        next(t for t in official if t not in batch),
    )
    first = next(
        (t for t in rows if t["priority"] == "P1" and t["id"] == "CVE-2026-159220"),
        next(t for t in rows if t["priority"] == "P1" and not t["chromium_only"]),
    )
    kernel = [r for r in rows if r["group"] == "内核初筛"]
    chromium = [
        t for t in rows if t["priority"] == "P1" and t["chromium_only"] and t["id"] != first["id"]
    ][:8]
    assert len(chromium) > 3
    eligible = sum(t["priority"] == "P2" for t in kernel)
    assert eligible and all(t["priority"] in ("P2", "P3") for t in kernel)
    scenarios = [
        ("P0 单条", [single], 10),
        ("P0 月报", batch, 11),
        ("P1 组件", [first], 13),
        ("Chromium / ArkWeb 批次", chromium, 14),
        ("内核入队", kernel, 16),
        ("P2 摘要", [], 18),
        ("重复轮询", [], 19),
    ]
    result = {
        "mode": "仅本地模拟，未访问飞书或 QQ",
        "input_kernel": len(kernel),
        "eligible_kernel": eligible,
        "archived_kernel": len(kernel) - eligible,
        "reduction_pct": round(100 * (1 - 1 / eligible), 3),
        "cases": [],
    }
    with TemporaryDirectory() as temp:
        db = storage.connect(Path(temp) / "demo.sqlite3")
        channels = ("feishu", "qq")

        def run(channel, hr):
            return routing.deliver(
                db,
                observed,
                channel,
                now=datetime(2026, 12, 29, hr),
                transport=lambda ch, payload: sent[ch].append(payload),
            )

        try:
            observed = []
            sent = {ch: [] for ch in channels}
            for ch in channels:
                assert run(ch, 9)["baseline"]
            for label, incoming, hr in scenarios:
                sent = {ch: [] for ch in channels}
                observed.extend(incoming)
                now = time.time()
                storage.observe(db, incoming, [], now, now)
                detail = {ch: run(ch, hr) for ch in channels}
                expected = 0 if hr in (16, 19) else 1
                for ch in channels:
                    assert detail[ch]["batches"] == len(sent[ch]) == expected
                    assert detail[ch]["records"] == (eligible if hr == 18 else len(incoming) * expected)
                result["cases"].append(
                    {
                        "name": label,
                        "hour": hr,
                        "added": len(incoming),
                        "delivered": detail,
                        "payload": sent,
                    }
                )
        finally:
            db.close()
    return result


def render(data):
    def element(obj):
        kind = obj["tag"]
        if kind == "div":
            return "<p>" + escape(obj["text"]["content"]) + "</p>"
        if kind == "button":
            return (
                '<a href="'
                + escape(obj["behaviors"][0]["default_url"])
                + '" target="_blank" rel="noopener noreferrer">'
                + escape(obj["text"]["content"])
                + " ↗</a>"
            )
        if kind == "column_set":
            return '<div class="pair">' + "".join(element(c) for c in obj["columns"]) + "</div>"
        nested = "".join(element(c) for c in obj["elements"])
        if kind == "collapsible_panel":
            return "<details><summary>查看候选编号</summary>" + nested + "</details>"
        return "<div>" + nested + "</div>"

    out = []
    for case in data["cases"]:
        c = case["payload"]["feishu"]
        count = case["delivered"]["feishu"]["records"]
        title = f"<small>{case['hour']:02}:00　模拟节点</small><h2>{case['name']}</h2>"
        if not c:
            msg = (
                "内核候选按等级入队或归档，两个渠道均无即时推送。"
                if case["added"]
                else "输入没有变化，两个渠道新增消息均为 0。"
            )
            out.append('<section class="quiet">' + title + "<p>" + msg + "</p></section>")
            continue
        card = c[0]
        content = "".join(element(a) for a in card["body"]["elements"])
        qq = escape(case["payload"]["qq"][0])
        out.append(
            f'<section>{title}<b>每渠道 1 个批次 · {count:,} 条记录</b><div class="pair"><article><label>飞书卡片 · 结构预览</label><h3>{escape(card["header"]["title"]["content"])}</h3>{content}</article><article><label>QQ · OneBot 消息正文</label><p>{qq}</p></article></div></section>'
        )
    return (
        """<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>公开漏洞情报 · 离线通知演示</title><style>
*{box-sizing:border-box}body{margin:0;background:#f4f6f9;color:#203550;font:15px/1.75 system-ui,"Microsoft YaHei",sans-serif}
main{width:min(1160px,94%);margin:32px auto}header,section{padding:clamp(16px,3vw,32px);border-radius:18px;margin-bottom:20px}
header{background:#132a44;color:white}header a{color:#9eebdb}h1,h2,h3{line-height:1.4;margin:7px 0 16px}h1{font-size:clamp(24px,4vw,39px)}
section{background:white}small,label{color:#08756e;font-size:13px;font-weight:700}section>b{color:#52667f}.pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;margin-top:12px}
article{background:#f6f9fc;padding:18px;border:1px solid #d9e2ef;border-radius:12px;overflow-wrap:anywhere}article+article{background:#edf8f5}
p{white-space:pre-wrap;overflow-wrap:anywhere}article .pair{background:#e7eff9;border-radius:8px;padding:0 12px}summary{cursor:pointer;color:#2565a8}
a{color:#185994;margin-right:16px}article a{display:inline-block}.quiet{border-left:5px solid #56a799}.quiet p{margin:0}
@media(max-width:760px){.pair{grid-template-columns:1fr}article .pair{gap:0}article{padding:12px}}
</style><main><header><a href="../output/index.html">返回情报看板</a><a href="../verification/demo.json">查看模拟载荷</a>
<h1>从版本初筛到群消息</h1><p>离线演示 · 采用公开记录快照和虚拟时钟。所有发送均由本地函数接收，页面展示消息内容和卡片结构，不代表客户端截图、真实回执或当日新增。</p>"""
        + f"""<strong>{data["input_kernel"]:,} 条内核候选　→　{data["archived_kernel"]:,} 条归档　+　{data["eligible_kernel"]:,} 条合为每渠道 1 条摘要</strong></header>"""
        + "".join(out)
        + "</main></html>"
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("演示校验需要启用断言")
    data = simulate(load(OUT / "records.json"))
    dump(BASE / "verification" / "demo.json", data)
    save(BASE / "演示" / "预警卡片.html", render(data).encode("utf-8"))
    print({k: v for k, v in data.items() if k != "cases"})
    for row in data["cases"]:
        print(row["name"], {k: v["batches"] for k, v in row["delivered"].items()})
