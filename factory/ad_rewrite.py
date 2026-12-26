# -*- coding: utf-8 -*-
"""ABP 规则 → Shadowrocket URL Rewrite 的转换器。

本模块只提供转换函数：Cats-Team adblock.txt 由 ad_cats_team 取数并调用这里
转换（见 _rewrite_host_path 的过滤判据）。早先直接从 EasyList China + AdGuard
中文过滤器生成 ad_rewrite.list 的构建步骤已从流水线移除。
"""

from __future__ import annotations

import re

from ad_block_util import normalize_rewrite_body
from ad_filters import (
    abp_regex_close_index,
    should_skip_scoped_options,
    split_rule_options,
)
from build_util import FACTORY_ROOT

_TEMPLATE_DIR = FACTORY_ROOT / 'template'

_ACTION = 'reject'
_ABP_REGEX_FLAGS_RE = re.compile(r'^[a-z]*$')


# ABP 的 `^` 是「分隔符」：匹配 URL 结尾，或任何不属于
# [A-Za-z0-9._%-] 的字符（如 / ? : & = #）。当成字面 \^ 转义会生成
# `alicdn\.com\^...` 这种永不命中的死规则（正常 URL 里没有 ^）。
_ABP_SEPARATOR_RE = r'($|[^A-Za-z0-9._%-])'


def _wildcard_escape(pattern: str) -> str:
    out: list[str] = []
    for ch in pattern:
        if ch == '*':
            out.append(r'[\w-]+')
        elif ch == '^':
            out.append(_ABP_SEPARATOR_RE)
        elif ch == '|':
            # ABP 的 | 是锚点（首尾表示行锚，中间极少出现），不是字面竖线；
            # 转成 \| 同样只能匹配到含 '|' 的畸形 URL。这里按「主机/路径边界」处理。
            out.append(r'(?=$|[:/?#])')
        elif ch in r'.[](){}+?$\\':
            out.append('\\' + ch)
        else:
            out.append(ch)
    return ''.join(out)


def _host_to_re(host: str) -> str:
    host = host.split(':', 1)[0]
    escaped = _wildcard_escape(host)
    return rf'([\w-]+\.)*{escaped}'


def _parse_abp_regex(pattern: str) -> tuple[str, str] | None:
    """ABP 正则格式 /regexp/flags；与路径过滤器 /foo/bar 区分。"""
    close = abp_regex_close_index(pattern)
    if close is None:
        return None
    flags = pattern[close + 1 :]
    if flags and not _ABP_REGEX_FLAGS_RE.fullmatch(flags):
        return None
    inner = pattern[1:close]
    if not inner or len(inner) < 3:
        return None
    return inner, flags


_REJECT_TAIL_RE = re.compile(r'\s+-?\s*reject(-[\w.]+)?$', re.I)


def rewrite_pattern_key(line: str) -> str:
    """去重用的规则键：去掉行尾动作词并统一大小写。

    模板写 `x - reject` / `x - reject-dict`，生成的是 `x reject`，直接
    字符串比对永远不等，去重分支等于不存在。
    """
    return _REJECT_TAIL_RE.sub('', line.strip()).strip().lower()


def _rewrite_prefix() -> str:
    return r'^https?:\/\/'


def abp_network_rule_to_rewrite(
    line: str,
    *,
    allow_domain_block: bool = False,
    skip_scoped_options: bool = True,
) -> str | None:
    if '##' in line or '#@#' in line or '#?#' in line:
        return None

    pattern, opts = split_rule_options(line)
    if not pattern:
        return None
    if skip_scoped_options and should_skip_scoped_options(opts):
        return None
    if re.search(r'replace=|removeparam', opts, re.I):
        return None

    # 完整 URL：|http(s)://host/path（不含通配与残缺域名）
    if pattern.startswith('|http://') or pattern.startswith('|https://'):
        url = pattern[1:]
        if url.endswith('^'):
            url = url[:-1]
        url = re.sub(r'^https?://', '', url)
        if not url or len(url) < 6 or '*' in url:
            return None
        if url.endswith('.') or url.count('.') < 1:
            return None
        return rf'{_rewrite_prefix()}{_wildcard_escape(url)} {_ACTION}'

    # ||host/path^ 或 ||host^（整域）
    if pattern.startswith('||'):
        body = pattern[2:]
        if body.endswith('^'):
            body = body[:-1]
        body = body.lstrip('*/')
        if not body:
            return None

        if '/' in body:
            host, path = body.split('/', 1)
            if not host or not path or len(path) < 3:
                return None
            if '*' in host and host.count('.') < 1:
                return None
            return (
                rf'{_rewrite_prefix()}{_host_to_re(host)}\/'
                f'{_wildcard_escape(path)} {_ACTION}'
            )

        star = body.find('*')
        if star > 0 and '.' in body[:star]:
            host, path = body[:star], body[star + 1 :]
            if host and path and len(path) >= 3:
                return (
                    rf'{_rewrite_prefix()}{_host_to_re(host)}\/'
                    f'.*{_wildcard_escape(path)}.* {_ACTION}'
                )

        if not allow_domain_block:
            return None
        if body.count('.') < 1 and '*' not in body:
            return None
        return rf'{_rewrite_prefix()}{_host_to_re(body)} {_ACTION}'

    # ABP 正则：仅保留以 ^https 开头的完整 URL 正则
    parsed = _parse_abp_regex(pattern)
    if parsed is not None:
        inner, _flags = parsed
        if inner.startswith('^https'):
            return f'{inner} {_ACTION}'
        return None

    # 不转换泛路径 /path、.com/path（在 ABP 为全站通用，在 SR 全局 Rewrite 极易误伤）
    return None


def static_rewrite_keys() -> set[str]:
    static = normalize_rewrite_body(
        (_TEMPLATE_DIR / 'adblock_rewrite_static.txt').read_text(encoding='utf-8')
        if (_TEMPLATE_DIR / 'adblock_rewrite_static.txt').is_file()
        else ''
    )
    return {
        ln.strip()
        for ln in static.splitlines()
        if ln.strip() and not ln.strip().startswith('#')
    }
