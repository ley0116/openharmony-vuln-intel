"""Read-only per-ID evidence for CVE Services backfills, grouped by completed poll."""

from collections import Counter

import storage
from feeds import CVE

RESULTS = {
    "confirmed": "已确认",
    "absent": "未查到公开记录",
    "budget_wait": "等待下一批",
    "backoff": "退避等待",
    "limited": "限流等待",
    "failed": "本轮失败",
}
METHODS = {"request": "联网", "cache": "有效缓存", "deferred": "未请求"}
PENDING = {"budget_wait", "backoff", "limited", "failed"}
STATES = ("PUBLISHED", "REJECTED", "RESERVED")
FIELDS = dict(id="编号", result="本轮结果", method="查询方式", status="已知状态",
              checked="最近有效响应时间 UTC", url="公开查询入口")


def rows(items):
    for code, result, method, state, stamp in items:
        yield dict(id=code, result=RESULTS[result], method=METHODS[method], status=state,
                   checked=storage.iso(stamp) if stamp else "",
                   url="https://cveawg.mitre.org/api/cve-id/" + code)


def validate(items, queue):
    """Reject incomplete or inconsistent details rather than certifying a partial comparison."""
    if not isinstance(items, list) or not isinstance(queue, dict):
        raise ValueError("缺少编号补查明细或统计")
    seen = set()
    counts = Counter()
    for item in items:
        if not isinstance(item, (list, tuple)) or len(item) != 5:
            raise ValueError("编号补查明细格式错误")
        code, result, method, state, stamp = item
        if (not isinstance(code, str) or not CVE.fullmatch(code) or code in seen
                or not isinstance(result, str) or result not in RESULTS
                or not isinstance(method, str) or method not in METHODS
                or state not in ("", *STATES)
                or type(stamp) not in (int, float) or not 0 <= stamp < 253402300799
                or (result == "confirmed" and (not state or not stamp))
                or (result == "absent" and (state or not stamp))
                or (state and not stamp)
                or (method == "deferred") != (result in PENDING - {"failed"})
                or (result == "failed" and method != "request")):
            raise ValueError("编号补查明细含有错误或重复记录")
        counts[result] += 1
        seen.add(code)
    counts["total"] = len(items)
    counts["pending"] = sum(counts[k] for k in PENDING)
    for key in (*RESULTS, "total", "pending"):
        if type(queue.get(key)) is not int or counts[key] != queue[key]:
            raise ValueError("编号补查明细与汇总不一致")


def sample(db, at=None):
    """Use the next transactional overall marker, even when timestamps repeat."""
    if at is not None and (type(at) is not int or not 0 < at < 2**63):
        raise ValueError("轮询序号须为正整数")
    row = db.execute("""
        SELECT a.seq,a.finished_at,a.details,s.details
        FROM source_runs s JOIN source_runs a
          ON a.seq=(SELECT MIN(seq) FROM source_runs WHERE source='overall' AND seq>s.seq)
         AND s.started_at=a.started_at AND s.finished_at=a.finished_at AND s.mode=a.mode
        WHERE s.source='CVE-upstream' AND (? IS NULL OR a.seq=?)
        ORDER BY s.seq DESC LIMIT 1
    """, (at, at)).fetchone()
    if not row:
        if at is not None:
            raise ValueError("指定轮次没有补查记录，请使用含 CVE-upstream 的轮询序号")
        return None, None
    seq, end, meta, raw = row
    details = storage.details(raw)
    if storage.details(meta).get("failed") is not False or "items" not in details:
        return seq, None
    items = details["items"]
    validate(items, details.get("queue"))
    return seq, {"time": storage.iso(end), "items": items}


def report(db, at=None, compare=None, pending_only=False):
    seq, current = sample(db, at)
    if current is None:
        if compare is not None:
            raise ValueError("本轮没有完整编号明细，无法对账")
        return dict(available=False, seq=seq, reason="本机尚无明细或该轮未保存完整明细")
    items = current["items"]
    pending = {i[0] for i in items if i[1] in PENDING}
    output = dict(available=True, seq=seq, time=current["time"], total=len(items), pending=len(pending),
                  records=list(rows(i for i in items if not pending_only or i[0] in pending)))
    if compare is not None:
        before, previous = sample(db, compare)
        if not previous or before >= seq:
            raise ValueError("请指定更早且有完整编号明细的轮询序号")
        original = {i[0] for i in previous["items"] if i[1] in PENDING}
        outcomes = {i[0]: i[1] for i in items}
        groups = {key: [] for key in ("confirmed", "absent", "pending", "outside")}
        for code in sorted(original):
            result = outcomes.get(code, "outside")
            groups["pending" if result in PENDING else result].append(code)
        output["comparison"] = dict(seq=before, initial_pending=len(original), **groups,
                                    new_pending=sorted(pending - original))
    return output
