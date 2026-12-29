"""Replay two recorded changes with delivery disabled, using disposable channel state."""

import tempfile
from pathlib import Path
from unittest.mock import patch

from collect import BASE, load
from notify import dispatch


def apply_changes(previous, delta):
    result = previous.copy()
    for key, value in delta.items():
        if value is None:
            del result[key]
        else:
            result[key] = value
    return result


def replay():
    a = {r["id"]: r for r in load(BASE / "snapshot/2026-12-28/records.json")}
    case = load(BASE / "verification/case-1229.json")
    b = apply_changes(a, case["data_delta"])
    c = apply_changes(b, case["version_delta"])
    print("公开记录回放  ·  首轮 / 仅更新情报 / 更新规则 / 重复运行")
    with (
        tempfile.TemporaryDirectory() as folder,
        patch("notify.send") as mock_send,
        patch("notify.time.sleep"),
    ):
        for channel in ("local", "feishu", "qq"):

            def run(snapshot, channel=channel):
                items = sorted(
                    snapshot.values(),
                    key=lambda t: (t["date"][:7], t["group"] == "维护分支公告", t["date"], t["id"]),
                    reverse=True,
                )
                return dispatch(
                    items, channel, Path(folder), outside=case["outside"] if snapshot is c else None
                )[0]

            events = [run(x) for x in (a, b, c, c)]
            totals = list(map(len, events))
            print(channel, " / ".join(str(n) for n in totals), flush=True)
            expected = [0, 1, 4, 0] if channel == "local" else [0, 0, 3, 0]
            if totals != expected:
                raise AssertionError((channel, totals, expected))
            if channel == "local":
                for group in events:
                    for event in group:
                        print("  ", event.splitlines()[0], event.splitlines()[1].split("  ")[0])
        if mock_send.call_count != 6:
            raise AssertionError("发送计数不符")
        print("PASS  两个模拟渠道各 3 条。未访问外部接口，未改变运行目录的渠道状态。")


if __name__ == "__main__":
    replay()
