# -*- coding: utf-8 -*-
"""拉取 Cats-Team AdRules，生成 Shadowrocket URL Rewrite。

只保留 MITM 名单能覆盖的规则：rewrite 必须解密 HTTPS 才能生效，目标域名
不在 [MITM] hostname 里的规则永远不会命中，留着只会让模块膨胀
（实测 8.5 万条里 99.98% 属于这类）。
"""

from __future__ import annotations

import re
import time
from typing import Set

from ad_block_util import (
    is_dedicated_module_abp_rule,
    is_dedicated_module_rewrite,
    parse_mitm_hostname_value,
)
from ad_filters import iter_filter_rules
from dedicated_modules import get_dedicated_module_index
from ad_rewrite import abp_network_rule_to_rewrite, static_rewrite_keys
from build_util import FACTORY_ROOT, RESULTANT_DIR, atomic_write, fetch_text, log

CATS_TEAM_RULES_URL = (
    'https://raw.githubusercontent.com/Cats-Team/AdRules/main/adblock.txt'
)
_OUTPUT = RESULTANT_DIR / 'cats_team_rewrite.list'

_REWRITE_HOST_RE = re.compile(
    r'\\/\\/(?:\(\[\\w-\]\+\\\.\)\*)?([a-zA-Z0-9][a-zA-Z0-9.\\-]+)'
)


def _rewrite_host(rewrite: str) -> str | None:
    """从 `^https?:\\/\\/([\\w-]+\\.)*host\\/path reject` 里取出 host。"""
    m = _REWRITE_HOST_RE.search(rewrite)
    if not m:
        return None
    return m.group(1).replace('\\.', '.').rstrip('\\').lower()


def _mitm_hosts() -> list[str]:
    path = FACTORY_ROOT / 'template' / 'adblock_mitm_hosts.txt'
    if not path.is_file():
        return []
    raw = parse_mitm_hostname_value(path.read_text(encoding='utf-8'))
    return [h.strip().lower() for h in raw.split(',') if h.strip()]


def _host_in_mitm(host: str, hosts: list[str]) -> bool:
    for h in hosts:
        if '*' in h or '?' in h:
            rx = '^' + re.escape(h).replace(r'\*', '.*').replace(r'\?', '.') + '$'
            if re.match(rx, host):
                return True
        elif host == h or host.endswith('.' + h):
            return True
    return False
def _cats_line_to_rewrite(line: str) -> str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith('!'):
        return None
    if stripped.startswith('@@'):
        return None
    return abp_network_rule_to_rewrite(
        stripped,
        allow_domain_block=True,
        skip_scoped_options=True,
    )


def build() -> dict:
    get_dedicated_module_index.cache_clear()
    static_keys = static_rewrite_keys()
    mitm = _mitm_hosts()
    text = fetch_text(CATS_TEAM_RULES_URL)
    rewrites: Set[str] = set()
    skipped_replace = 0
    skipped_dup = 0
    skipped_other = 0
    skipped_no_mitm = 0

    for line in iter_filter_rules(text):
        raw = line.strip()
        if is_dedicated_module_abp_rule(raw):
            skipped_other += 1
            continue
        if '$replace' in raw.lower():
            skipped_replace += 1
            continue
        rewrite = _cats_line_to_rewrite(raw)
        if rewrite is None:
            skipped_other += 1
            continue
        if is_dedicated_module_rewrite(rewrite):
            skipped_other += 1
            continue
        if rewrite in static_keys or rewrite in rewrites:
            skipped_dup += 1
            continue
        # 目标域名不在 MITM 名单：HTTPS 无法解密，规则永不生效
        host = _rewrite_host(rewrite)
        if host and mitm and not _host_in_mitm(host, mitm):
            skipped_no_mitm += 1
            continue
        rewrites.add(rewrite)

    header = (
        f'# Cats-Team AdRules @ {time.strftime("%Y-%m-%d %H:%M:%S")}\n'
        f'# source: {CATS_TEAM_RULES_URL}\n'
        f'# 仅保留 MITM 可解密的目标（其余永不生效，已丢弃 {skipped_no_mitm} 条）\n'
    )
    body = '\n'.join(sorted(rewrites)) + '\n'
    atomic_write(_OUTPUT, header + body)
    log(
        f'ad_cats_team: {len(rewrites)} rewrite lines '
        f'({skipped_dup} dup static, {skipped_replace} $replace, '
        f'{skipped_other} other skipped, {skipped_no_mitm} no-mitm dropped)'
    )
    return {
        'rewrites': len(rewrites),
        'skipped_dup': skipped_dup,
        'skipped_replace': skipped_replace,
        'skipped_other': skipped_other,
        'skipped_no_mitm': skipped_no_mitm,
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
