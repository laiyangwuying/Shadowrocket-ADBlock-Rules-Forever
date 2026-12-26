# -*- coding: utf-8 -*-
"""Cats-Team 广告列表拉取与 ABP 规则行解析。"""

from __future__ import annotations

import re
from typing import Iterator

from build_util import fetch_text

CATS_TEAM_DNS_URL = (
    'https://raw.githubusercontent.com/Cats-Team/AdRules/refs/heads/main/dns.txt'
)
# Cats-Team 内容规则（ABP）：其纯主机名规则并入 DNS 级 ad.rule-set；
# 同时 renderer 供 ad_cats_team 转 URL Rewrite 用，两处共用一份缓存避免重复下载 5MB。
CATS_TEAM_ADBLOCK_URL = (
    'https://raw.githubusercontent.com/Cats-Team/AdRules/main/adblock.txt'
)

_cats_team_dns_cache: str | None = None
_cats_team_adblock_cache: str | None = None

# $badfilter 的语义是「禁用另一条过滤规则」，本身不拦截任何流量；
# 转成 REJECT 等于把上游特意放行的目标又拦掉，必须与美化类选项一起排除。
_SKIP_OPTION_RE = re.compile(
    r'elemhide|generichide|specifichide|append|removeparam|redirect|badfilter',
    re.I,
)
# 带作用域限制的选项无法忠实转为 Shadowrocket 全局规则
_SKIP_SCOPED_OPTS_RE = re.compile(
    r'domain=|denyallow|third-party|first-party|popup|subdocument|xmlhttprequest|'
    r'websocket|image|script|stylesheet|font|media|object|match-case|~',
    re.I,
)


def fetch_cats_team_dns(*, force: bool = False) -> str:
    """Cats-Team AdRules DNS 列表（供 conf 域名 REJECT）。"""
    global _cats_team_dns_cache
    if _cats_team_dns_cache is not None and not force:
        return _cats_team_dns_cache
    _cats_team_dns_cache = fetch_text(CATS_TEAM_DNS_URL) + '\n'
    return _cats_team_dns_cache


def fetch_cats_team_adblock(*, force: bool = False) -> str:
    """Cats-Team AdRules 内容规则列表（ABP 语法，adblock.txt）。"""
    global _cats_team_adblock_cache
    if _cats_team_adblock_cache is not None and not force:
        return _cats_team_adblock_cache
    _cats_team_adblock_cache = fetch_text(CATS_TEAM_ADBLOCK_URL) + '\n'
    return _cats_team_adblock_cache


def iter_filter_rules(text: str) -> Iterator[str]:
    """ABP 网络规则行（跳过例外 @@，供 adblock.txt 等）。"""
    for line in iter_dns_lines(text):
        if line.startswith('@@'):
            continue
        yield line


def iter_dns_lines(text: str) -> Iterator[str]:
    """dns.txt 有效行（保留 @@ 例外；跳过 ! / # 注释）。"""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('!') or line.startswith('#'):
            continue
        if line.startswith('['):
            continue
        yield line.split('!', 1)[0].strip()


def abp_regex_close_index(pattern: str) -> int | None:
    """ABP `/regexp/` 闭合斜杠下标；跳过 `\\/`，找不到则 None。"""
    if not pattern.startswith('/') or len(pattern) < 2:
        return None
    i = 1
    n = len(pattern)
    while i < n:
        if pattern[i] == '\\':
            i += 2
            continue
        if pattern[i] == '/':
            return i
        i += 1
    return None


def split_rule_options(rule: str) -> tuple[str, str]:
    # `/regex$/ $opts` 里的 `$` 是正则锚点，不能当选项分隔符
    close = abp_regex_close_index(rule)
    if close is not None:
        rest = rule[close + 1 :]
        dollar = rest.find('$')
        flags = rest if dollar < 0 else rest[:dollar]
        if flags == '' or flags.isalpha() and flags.islower():
            if dollar < 0:
                return rule.strip(), ''
            return rule[: close + 1 + dollar].strip(), rest[dollar + 1 :].strip()
    if '$' not in rule:
        return rule, ''
    pattern, opts = rule.split('$', 1)
    return pattern.strip(), opts.strip()


def should_skip_options(opts: str) -> bool:
    if not opts:
        return False
    return bool(_SKIP_OPTION_RE.search(opts))


def should_skip_scoped_options(opts: str) -> bool:
    """跳过带 domain=/third-party 等上下文选项的规则（避免误伤）。"""
    if not opts:
        return False
    if should_skip_options(opts):
        return True
    return bool(_SKIP_SCOPED_OPTS_RE.search(opts))
