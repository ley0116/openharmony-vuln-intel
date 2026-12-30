"""Comparable upstream versions, kept separate from the original package declarations."""

import calendar
import json
import re
from datetime import date
from functools import lru_cache
from pathlib import Path

PROFILES = json.loads(Path(__file__).with_name("version_profiles.json").read_bytes())
SHA = re.compile(r"[0-9a-fA-F]{40}")
RPM = re.compile(r"(.+?)-[\d.]+\.oe\d+(?:sp\d+)?", re.IGNORECASE)
PRE = re.compile(r"([\d.]+)-?(alpha|beta|rc)[.-]?(\d*)", re.IGNORECASE)
PRERANK = {"alpha": -3, "beta": -2, "rc": -1}


@lru_cache(maxsize=16384)
def normalize_version(raw_ver, repo="", component=""):
    s = str(raw_ver).strip()
    name = (repo or component or "").removeprefix("third_party_").split("@")[0]
    if SHA.fullmatch(s):
        return ""
    if name and (m := RPM.fullmatch(s)):
        s = m[1]
    if name in ("skia", "tpc_chromium_third_party_skia", "chromium") and re.fullmatch(r"m\d{2,3}", s):
        return s[1:] + ".0"
    if name in ("re2", "notofonts", "tex-hyphen"):
        s = re.sub(r"^(?:noto-monthly-release-|CTAN-|NotoSansMath-v)", "", s)
        if name == "re2" and re.fullmatch(r"\d{4}-?\d{2}-?\d{2}", s):
            try:
                s = date.fromisoformat(s).strftime("%Y.%m.%d")
            except ValueError:
                return ""
    if name == "noto-cjk":
        s = s.removeprefix("Serif")
    if name == "libedit" and re.fullmatch(r"\d+\.\d+-\d{8}", s):
        s = s.replace("-", ".")
    if name == "expat" and s.startswith("R_"):
        s = s[2:]
    if name == "python":
        # CPython uses PEP 440 short pre-release names. "1.1.1a" in OpenSSL means a patch.
        s = re.sub(r"(?<=\d)(a|b)(?=\d+$)", lambda m: {"a": "alpha", "b": "beta"}[m[1]], s)
    if name:
        s = re.sub(r"^(?:vulkan-sdk-|vulkan-cts-|openssl-|canvaskit/)", "", s, flags=re.IGNORECASE)
    s = (
        re.sub(r"^(?:version-|[vV](?=\d)|pcre2-|cares-|STABLE-|fuse-|Release_)", "", s)
        .removesuffix("_RELEASE")
        .replace("_", ".")
    )
    return s.removeprefix(PROFILES.get(name, {}).get("prefix", ""))


@lru_cache(maxsize=30000)
def number(value):
    s = normalize_version(value)
    if not re.fullmatch(r"\d{1,9}(?:\.\d{1,9}){0,5}", s):
        return None
    nums = tuple(map(int, s.split(".")))
    return nums + (0,) * (6 - len(nums))


@lru_cache(maxsize=30000)
def order_key(value, component=None):
    name = (component or "").removeprefix("third_party_").split("@")[0]
    s = normalize_version(value, name)
    numeric = number(s)
    if numeric is not None:
        return numeric + (0, 0)
    if name and (m := PRE.fullmatch(s)) and (v := number(m[1])) and len(m[3]) <= 8:
        return v + (PRERANK[m[2].lower()], int(m[3] or 0))
    profile = PROFILES.get(name)
    if (
        profile
        and (m := re.fullmatch(r"([\d.]+)([a-z])", s))
        and (v := number(m[1]))
        and profile.get("series", m[1]) == m[1]
        and m[2] in profile["letters"]
    ):
        return v + (1, profile["letters"].index(m[2]) + 1)
    return None


def check(version, rule, component=None, *, cna=False):
    v = order_key(version, component)
    if v is None or rule.get("kind") == "git" or rule.get("excluded"):
        return None
    uncertain = bool(rule.get("manual"))
    bounds = []

    def parse(raw):
        return order_key(raw, component)

    if rule.get("exact") not in ("*", "-", "", None):
        x = parse(rule["exact"])
        if x is None:
            return None
        bounds.append(v == x)
    for key, op in (
        ("versionStartIncluding", lambda a, b: a >= b),
        ("versionStartExcluding", lambda a, b: a > b),
        ("versionEndIncluding", lambda a, b: a <= b),
        ("versionEndExcluding", lambda a, b: a < b),
    ):
        if key in rule:
            # CVE Record Format: a final asterisk in lessThan represents an
            # arbitrarily large component. Keep the lower bound and changes.
            if cna and key == "versionEndExcluding" and "versionStartIncluding" in rule:
                end = str(rule[key])
                if end == "*":
                    continue
                if re.fullmatch(r"(?:[0-9]{1,9}\.){1,5}\*", end):
                    prefix = tuple(map(int, end[:-2].split(".")))
                    bounds.append(v[:len(prefix)] <= prefix)
                    continue
            x = parse(rule[key])
            if x is None:
                uncertain = True
                continue
            bounds.append(op(v, x))
    if not bounds:
        return None
    if not all(bounds):
        return False
    if uncertain:
        return None
    state = rule.get("initial", "affected")
    points = {}
    for change in rule.get("changes", []):
        at = parse(change.get("at", ""))
        if at is None or (at in points and points[at] != change.get("status")):
            return None
        points[at] = change.get("status")
    for at in sorted(points):
        if at <= v:
            state = points[at]
    return {"affected": True, "unaffected": False}.get(state)


def month_offset(day, months):
    year, month = divmod(day.year * 12 + day.month - 1 + months, 12)
    return date(year, month + 1, min(day.day, calendar.monthrange(year, month + 1)[1]))


def maintenance_stage(branch, day, as_of, stopped=False):
    if stopped:
        return "已停维"
    try:
        released = date.fromisoformat(day)
    except (ValueError, TypeError):
        return "待核"
    a, b = (24, 42) if branch.endswith("-LTS") else (12, 24)
    if as_of < released:
        return "待核"
    if as_of < month_offset(released, a):
        return "主动"
    if as_of < month_offset(released, b):
        return "被动"
    return "超出默认期，按公告跟踪"
