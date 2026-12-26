# -*- coding: utf-8 -*-
"""把 blackmatrix7 BlockHttpDNS 并入广告 RULE-SET。

Cats-Team 已覆盖绝大多数 HTTPDNS 域名；缺口是按 IP 直连的 HTTPDNS。
拉取失败时回退到 template/block_httpdns.list 快照。
"""

from __future__ import annotations

from ad import (
    dns_outputs_covers,
    to_rule_set_exact,
    to_rule_set_ip,
    to_rule_set_suffix,
)
from build_util import FACTORY_ROOT, atomic_write, fetch_text, log

BLOCK_HTTPDNS_URL = (
    'https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/'
    'master/rule/Shadowrocket/BlockHttpDNS/BlockHttpDNS.list'
)
SNAPSHOT_PATH = FACTORY_ROOT / 'template' / 'block_httpdns.list'

_CACHE: str | None = None


def fetch_block_httpdns(*, force: bool = False) -> str:
    global _CACHE
    if _CACHE is not None and not force:
        return _CACHE
    try:
        text = fetch_text(BLOCK_HTTPDNS_URL)
        if 'IP-CIDR,' not in text:
            raise RuntimeError('BlockHttpDNS 响应缺少 IP-CIDR')
        snapshot = text if text.endswith('\n') else text + '\n'
        if not SNAPSHOT_PATH.is_file() or SNAPSHOT_PATH.read_text(encoding='utf-8') != snapshot:
            atomic_write(SNAPSHOT_PATH, snapshot)
        _CACHE = text
        return text
    except Exception as exc:
        if SNAPSHOT_PATH.is_file():
            log(f'httpdns: fetch failed, use snapshot ({exc})')
            _CACHE = SNAPSHOT_PATH.read_text(encoding='utf-8')
            return _CACHE
        raise


def extra_rule_set_lines(
    suffix_domains: set[str],
    exact_hosts: set[str],
    wildcards: set[str],
    existing_lines: set[str] | None = None,
) -> tuple[list[str], dict[str, int]]:
    """返回 Cats-Team 尚未覆盖的 BlockHttpDNS 规则。"""
    existing = existing_lines or set()
    lines: list[str] = []
    stats = {'ip': 0, 'domain': 0, 'skipped': 0}
    seen: set[str] = set()

    for raw in fetch_block_httpdns().splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        parts = [p.strip() for p in line.split(',')]
        if len(parts) < 2:
            continue
        kind, value = parts[0].upper(), parts[1]
        out = ''
        if kind in ('IP-CIDR', 'IP-CIDR6'):
            out = to_rule_set_ip(value)
            stats_key = 'ip'
        elif kind == 'DOMAIN':
            host = value.lower().strip('.')
            if dns_outputs_covers(host, suffix_domains, exact_hosts, wildcards):
                stats['skipped'] += 1
                continue
            out = to_rule_set_exact(host)
            stats_key = 'domain'
        elif kind == 'DOMAIN-SUFFIX':
            host = value.lower().strip('.')
            # 不能把 exact_hosts 传进去：ad.rule-set 里只有 DOMAIN,<host>（仅精确
            # 匹配）时并不覆盖其子域，按"已覆盖"跳过会丢掉整片子域的 HTTPDNS 拦截。
            if dns_outputs_covers(host, suffix_domains, set(), wildcards):
                stats['skipped'] += 1
                continue
            out = to_rule_set_suffix(host)
            stats_key = 'domain'
        else:
            continue
        if not out or out in existing or out in seen:
            stats['skipped'] += 1
            continue
        seen.add(out)
        lines.append(out)
        stats[stats_key] += 1
    return lines, stats


def extra_rule_set_lines_from_outputs(outputs) -> tuple[list[str], dict[str, int]]:
    return extra_rule_set_lines(
        outputs.suffix_domains,
        outputs.exact_hosts,
        outputs.host_subdomain_only | outputs.host_patterns,
    )
