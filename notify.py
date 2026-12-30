"""Local-first, independent delivery checkpoints. Network sends require --send."""

import base64
import hashlib
import hmac
import json
import os
import time
from urllib.parse import urlsplit

import requests

from collect import BASE, dump, issues, load


class BatchRejected(ValueError):
    """A payload-specific refusal. Unknown errors stop this channel for the round."""


def message(t, action):
    def labels(keys):
        return "、".join(b.replace("OpenHarmony-", "") for b in keys) or "无"

    def brief(text):
        text = " ".join(text.split())
        return text if len(text) <= 220 else text[:219] + "…"

    lines = [
        f"OpenHarmony · {action} · {t['group']}",
        f"{t['id']}  {t['level']}  {t['date']}  {t.get('status', '')}".rstrip(),
        "组件  " + ("、".join(t["repos"]) or "待核对"),
        "公告分支  " + labels(t["branches"]),
        "上游初筛  " + labels(t["possible"]),
        brief(t["desc"]),
        "仅为公开情报，需核对补丁与产品配置。",
        t["links"][0],
    ]
    if t.get("version_hits"):
        versions = sorted({v.split(" / ")[1] for v in t["version_hits"] if len(v.split(" / ")) >= 3})
        if versions:
            lines.insert(3, "组件版本  " + "、".join(versions)[:120])
    if t.get("uncertain") and t["group"] == "待复核":
        lines.insert(-2, "待核对  " + brief(t["uncertain"][0]))
    return "\n".join(lines)


def send(channel, text):
    headers = {}
    if channel == "feishu":
        url = os.environ["OH_FEISHU_URL"]
        if urlsplit(url).hostname != "open.feishu.cn" or not url.startswith(
            "https://open.feishu.cn/open-apis/bot/v2/hook/"
        ):
            raise ValueError("飞书 URL 格式错误")
        payload = (
            {"msg_type": "interactive", "card": text}
            if isinstance(text, dict)
            else {"msg_type": "text", "content": {"text": text}}
        )
        secret = os.getenv("OH_FEISHU_SECRET")
        if secret:
            stamp = str(int(time.time()))
            sig = hmac.new((stamp + "\n" + secret).encode(), b"", hashlib.sha256).digest()
            payload.update(timestamp=stamp, sign=base64.b64encode(sig).decode())
    elif channel == "qq":
        url = os.environ["OH_ONEBOT_URL"].rstrip("/") + "/send_group_msg"
        u = urlsplit(url)
        if u.scheme != "https" and not (
            u.scheme == "http" and u.hostname in ("127.0.0.1", "::1", "localhost")
        ):
            raise ValueError("仅允许本地 HTTP 或 HTTPS 网关")
        payload = {"group_id": int(os.environ["OH_QQ_GROUP"]), "message": text, "auto_escape": True}
        if os.getenv("OH_ONEBOT_TOKEN"):
            headers["Authorization"] = "Bearer " + os.environ["OH_ONEBOT_TOKEN"]
    else:
        raise ValueError("unknown channel")
    ans = requests.post(url, json=payload, headers=headers, allow_redirects=False, timeout=15)
    ans.raise_for_status()
    if isinstance(ans.status_code, int) and not 200 <= ans.status_code < 300:
        raise ValueError("平台未确认")
    obj = ans.json()
    ok = (
        obj.get("code", obj.get("StatusCode")) == 0
        if channel == "feishu"
        else obj.get("retcode") == 0 and obj.get("status") == "ok"
    )
    if not ok:
        # Payload or keyword errors only. In particular, Feishu 11232 and HTTP
        # 429 are channel limits, not an invitation to try the next message.
        if channel == "feishu" and obj.get("code", obj.get("StatusCode")) in (9499, 19024):
            raise BatchRejected("飞书消息内容被拒")
        if channel == "qq" and obj.get("retcode") in (1413, 1422):
            raise BatchRejected("QQ 消息内容被拒")
        raise ValueError("平台拒收")


def ordinary_upstream(t):
    return t.get("kind") == "上游" and t.get("status") in ("", "PUBLISHED")


def fingerprint(t, *, legacy_blank=False):
    # Normalize only the notification key, never the displayed registry state.
    # Preserve existing published hashes, regardless of the data provider.
    if ordinary_upstream(t):
        t = dict(t, status="" if legacy_blank else "PUBLISHED")
    fields = [
        "group",
        "desc",
        "level",
        "score",
        "branches",
        "repos",
        "possible",
        "status",
        "date",
        "versions",
        "fixes",
        "version_hits",
        "ranges",
    ]
    values = [sorted(t[k]) if isinstance(t.get(k), list) else t.get(k) for k in fields]
    return hashlib.sha256(json.dumps(values, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def unchanged(t, saved, current, key):
    # Before backfill, some checkpoints contained a raw empty upstream status.
    return saved == current or (
        saved and ordinary_upstream(t) and saved == key(t, legacy_blank=True)
    )


def dispatch(records, channel="local", folder=BASE / "state", limit=30, degraded=False, outside=None):
    checkpoint = folder / (channel + ".json")
    previous = load(checkpoint, {})
    first = not checkpoint.exists()
    changes = []
    for t in records:
        i = t["id"]
        old = previous.get(i, {})
        active = (
            t["group"] in ("上游初筛", "内核初筛", "维护分支公告")
            or t["kind"] in ("外部提及", "邮件线索")
            and t["group"] != "已拒绝"
        )
        item = {"hash": fingerprint(t), "active": active}
        if old and unchanged(t, old.get("hash"), item["hash"], fingerprint):
            old["hash"] = item["hash"]
        if channel == "local" and t["group"] == "待复核" and t.get("uncertain"):
            item["review"] = hashlib.sha256(json.dumps(sorted(t["uncertain"])).encode()).hexdigest()
            # Earlier checkpoints had no separate digest of unresolved rule examples.
            if "review" not in old and old.get("hash") == item["hash"]:
                previous[i] = item
                continue
        if item == old:
            continue
        # A temporary source outage must not turn missing evidence into a withdrawal.
        # Deliver new items and explicit rejections; re-evaluate other changes next round.
        if degraded and old.get("active") and t["group"] != "已拒绝":
            continue
        if channel == "local" and not first and not active and not old.get("active"):
            changes.append(message(t, ("更新" if old else "新增") + " · 仅本地"))
        if not first and (active or old.get("active")):
            kind = (
                "转为非预警"
                if not active
                else "更新"
                if old.get("active")
                else "转入预警"
                if old
                else "新增"
            )
            text = message(t, kind)
            if channel != "local":
                if len(changes) >= limit:
                    issues.append(channel + " 达到单轮上限，后续轮次继续")
                    break
                try:
                    send(channel, text)
                except (ValueError, KeyError, requests.RequestException, AttributeError) as ex:
                    issues.append(channel + " 通知失败，下轮重试 " + type(ex).__name__)
                    break
                time.sleep(1)
            changes.append(text)
        previous[i] = item
        if channel != "local" and changes and (active or old.get("active")):
            dump(checkpoint, previous)
    # A formerly pending item now has explicit negative comparisons on all
    # branches. A record absent from the sources alone is never evidence of this.
    if channel == "local" and outside and not degraded and not first:
        for i in sorted(previous.keys() & outside.keys()):
            prior = previous[i]
            if prior.get("active"):
                continue
            row = outside[i]
            changes.append(
                "\n".join(
                    [
                        "OpenHarmony · 更新 · 仅本地 · 版本区间外",
                        i + "  " + row["repo"],
                        "本轮已比较的版本均在规则区间外，原记录移出复核列表。详见 evidence.csv。",
                        row["url"],
                    ]
                )
            )
            del previous[i]
    dump(checkpoint, previous)
    return changes, first
