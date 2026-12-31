"""Run all simulations in a disposable database. No real channel credentials or network."""

import argparse
import json
import socket
from contextlib import closing
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

import governance
import ledger
import notify
import operations
import routing
import scheduler
import screen
import storage

BRANCH = "OpenHarmony-6.1-LTS"
NEW = "OpenHarmony-8.0-Release"
STOP = "OpenHarmony-7.0-Release"
DAY = date(2026, 12, 18)
CHANNELS = ("feishu", "qq")


def require(value, message):
    if not value:
        raise AssertionError(message)


def example(key, score):
    return dict(
        id=key,
        group="维护分支公告",
        priority="P0",
        level="高危",
        score=score,
        score_source="模拟公告",
        status="",
        date="2026-12",
        branches=[BRANCH],
        possible=[],
        repos=["sample"],
        links=["https://example.org/demo"],
        desc="仅限隔离演练",
        reason="合成测试记录",
    )


def run():
    steps = []
    clock = datetime(2026, 12, 18, 9, tzinfo=UTC)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz) if tz else clock.replace(tzinfo=None)

    def forbid(*args, **kwargs):
        raise AssertionError("演练不得联网或调用真实发送器")

    timer = SimpleNamespace(time=lambda: clock.timestamp())
    with (
        TemporaryDirectory(prefix="oh-replay-") as directory,
        patch.object(storage, "DB", Path(directory) / "state" / "demo.db"),
        patch.object(socket, "getaddrinfo", forbid),
        patch.object(socket.socket, "connect", forbid),
        patch.object(notify, "send", forbid),
        patch.object(ledger, "datetime", Clock),
        patch.object(ledger, "time", timer),
        patch.object(routing, "time", timer),
        patch.object(routing, "issues", []),
        patch.object(screen, "issues", []),
        patch.object(scheduler, "issues", []),
        patch.object(scheduler.sources, "stats", {}),
    ):
        pages = {
            "2026-12": dict(
                body="| 6.1.x-LTS | tag |\n| 7.0.x | tag |", url="https://example.org/bulletin"
            )
        }
        policy = {
            "lifecycle": {"body": "模拟策略", "url": "https://example.org/policy"},
            "notes": {
                "body": "OpenHarmony 7.0 Release (2026-10-01)",
                "url": "https://example.org/notes",
            },
        }
        seed = [example("DEMO-01", 7.1)]
        inventory = [dict(branch=BRANCH, repo="sample", version="1.0")]
        stats = dict(
            mode="full",
            history={},
            sources={},
            warnings=[],
            references={},
            checks={},
            lifecycle=governance.assess(pages, policy, DAY, []),
        )

        def initialize():
            return ledger.initialize(
                storage, seed, inventory, [], stats, ledger.publications(pages, policy, [])
            )

        require(initialize()["build"] == 1, "首次建库序号错误")
        try:
            initialize()
        except ValueError as exc:
            require("拒绝覆盖" in str(exc), "未识别重复初始化")
        else:
            raise AssertionError("重复初始化未被拒绝")

        with closing(storage.connect(storage.DB)) as db:

            def scalar(sql):
                return db.execute(sql).fetchone()[0]

            def archive(rows):
                nonlocal clock
                clock += timedelta(minutes=15)
                storage.observe(db, rows, inventory, timer.time(), timer.time())
                return ledger.archive(db, rows, stats)

            def deliver(rows, count, *, baseline=False, degraded=False):
                for channel in CHANNELS:
                    sent = []
                    result = routing.deliver(
                        db,
                        rows,
                        channel,
                        degraded=degraded,
                        now=clock,
                        transport=lambda name, payload: sent.append((name, payload)),
                    )
                    require(
                        result == dict(baseline=baseline, batches=count, records=count), "模拟批次不符"
                    )
                    require(
                        len(sent) == count and all(name == channel for name, _ in sent), "模拟传输不符"
                    )
                    if count:
                        expected = {row["id"] for row in rows[:count]}
                        got = {key for key in expected if any(key in str(body) for _, body in sent)}
                        require(got == expected, "模拟载荷编号不符")

            require(scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='table'") == 13, "表数量不符")
            require(
                scalar("SELECT mode FROM builds WHERE seq=1") == "seed"
                and scalar("SELECT COUNT(*) FROM publications") == 3
                and scalar("SELECT COUNT(*) FROM revisions") == 1
                and scalar("SELECT COUNT(*) FROM channels") == 0,
                "历史初始化异常",
            )
            steps.append("13 表建库，公告和修订已归档，未建渠道基线，拒绝重复初始化")
            deliver(seed, 0, baseline=True)
            rows = [example("DEMO-01", 7.8), example("DEMO-02", 8.0)]
            delta = archive(rows)
            require(
                (delta["build"], delta["added"], delta["changed"], delta["absent"]) == (2, 1, 1, 0),
                "增量不符",
            )
            deliver(rows, 2)
            steps.append("首次静默建基线，第二轮新增 1 条、改分 1 条，模拟飞书和 QQ 各 2 批")
            delta = archive(rows)
            require(not any(delta[k] for k in ("added", "changed", "absent")), "重复输入产生变更")
            deliver(rows, 0)
            steps.append("重复同步无新增、变化或消失，两个模拟渠道均为 0 批")

            policy["notes"]["body"] += "\nOpenHarmony 8.0 Release (2026-12-17)"

            def transition(branch, before, after, notices=()):
                previous = [p["branch"] for p in stats["lifecycle"]]
                stats["lifecycle"] = governance.assess(pages, policy, DAY, notices, previous)
                change = archive(rows)
                saved = json.loads(scalar("SELECT delta FROM builds ORDER BY seq DESC LIMIT 1"))
                require(
                    saved["branches"] == change["branches"]
                    and any(
                        (e["branch"], e["before"], e["after"]) == (branch, before, after)
                        for e in saved["branches"]
                    ),
                    "分支迁移缺失",
                )

            transition(NEW, "未登记", "待确认")
            notice = [
                dict(
                    body="OpenHarmony 7.0-Release分支从12月18日起停止维护。Release SIG<br/>2026年12月18日",
                    url="https://example.org/stop",
                )
            ]
            transition(STOP, "主动", "已停维", notice)
            pages["2026-12"]["body"] = "模拟补丁表缺失"
            require(not screen.maintenance(pages) and screen.issues, "缺少补丁表告警")
            stats["warnings"] = list(screen.issues)
            transition(BRANCH, "主动", "待确认", notice)
            require(
                json.loads(scalar("SELECT source_state FROM builds ORDER BY seq DESC LIMIT 1"))[
                    "warnings"
                ]
                == screen.issues,
                "分支告警未写库",
            )
            steps.append("新增分支待确认，署名停维生效，缺失补丁表留存告警和状态变化")

            def cursors():
                return [tuple(x) for x in db.execute("SELECT * FROM routing ORDER BY channel,id")]

            def poll(degraded):
                stats["sources"] = {"demo": dict(failed=int(degraded), deferred=0)}
                stats["warnings"] = ["模拟限流超时"] if degraded else []
                scheduler.issues[:] = stats["warnings"]
                scheduler.sources.stats.update(stats["sources"])
                archive(rows)
                storage.log_run(
                    db, timer.time(), timer.time() + 1, "full", stats["sources"], stats["warnings"]
                )
                require(scheduler.degraded_inputs() == degraded, "降级判定错误")
                state = scalar(
                    "SELECT status FROM source_runs WHERE source='demo' ORDER BY seq DESC LIMIT 1"
                )
                require(state == ("degraded" if degraded else "ok"), "来源状态丢失")
                deliver(rows, 0 if degraded else 1, degraded=degraded)

            pages["2026-12"]["body"] = "| 6.1.x-LTS | tag |"
            stats["lifecycle"] = governance.assess(pages, policy, DAY, notice, [BRANCH, NEW, STOP])
            before = cursors()
            rows[0]["score"] = 8.2
            poll(True)
            require(cursors() == before, "降级时误推进渠道游标")
            poll(False)
            require(cursors() != before, "恢复后未推进渠道游标")
            deliver(rows, 0)
            steps.append("限流超时留痕，已知编号变更暂缓，恢复后各补 1 批且不重复")
            template = operations.template(db, rows[0]["id"])
            ledger.assess(db, dict(template, author="private-author", reason="private-reason"))
            view = operations.timeline(db, rows[0]["id"])
            require("待确认" in str(view["reviews"]) and "private-" not in str(view), "复核未脱敏")
            rows[0]["ranges"] = ["模拟上游范围更新"]
            require(archive(rows)["changed"] == 1, "证据变更未登记")
            stale = operations.reviews(db, True)
            require(
                stale["returned"] == 1 and stale["items"][0]["status"] == "证据已变化，需复核",
                "未提示重核",
            )
            steps.append("复核公开摘要与私密材料隔离，证据更新后提示重核")
            target = Path(directory) / "restored.db"
            operations.backup(storage.DB, target)
            with closing(operations.read_only(target)) as restored:
                require(restored.execute("PRAGMA integrity_check").fetchone()[0] == "ok", "备份损坏")
                require(operations.snapshot(restored) == operations.snapshot(db), "恢复前后快照不同")
                require(list(restored.iterdump()) == list(db.iterdump()), "恢复前后表数据不同")
            steps.append("在线备份通过完整性检查，恢复快照与全部表数据一致")
    return dict(simulation=True, network=False, stages=steps)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="完全隔离的七阶段离线演练")
    parser.add_argument("--json", action="store_true", help="在标准输出打印 JSON")
    args = parser.parse_args()
    report = run()
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print("离线模拟演练 · 全部使用合成数据，无真实外发或送达回执")
        for i, step in enumerate(report["stages"], 1):
            print(f"阶段 {i} 通过　{step}")
