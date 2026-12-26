# -*- coding: utf-8 -*-
"""银行 / 支付 MITM 排除名单。排除项必须写在 hostname 列表前面。"""

from __future__ import annotations

from pathlib import Path

from build_util import FACTORY_ROOT

EXCLUDE_PATH = FACTORY_ROOT / 'template' / 'mitm_exclude_hosts.txt'


def load_exclude_domains(path: Path | None = None) -> list[str]:
    file_path = path or EXCLUDE_PATH
    if not file_path.is_file():
        return []
    domains: list[str] = []
    seen: set[str] = set()
    for raw in file_path.read_text(encoding='utf-8').splitlines():
        line = raw.strip().lower()
        if not line or line.startswith('#'):
            continue
        line = line.lstrip('-').lstrip('*.')
        if not line or line in seen:
            continue
        seen.add(line)
        domains.append(line)
    return domains


def exclude_hostname_tokens(path: Path | None = None) -> list[str]:
    tokens: list[str] = []
    for domain in load_exclude_domains(path):
        tokens.append(f'-{domain}')
        tokens.append(f'-*.{domain}')
    return tokens


def prepend_mitm_excludes(hosts: list[str], path: Path | None = None) -> list[str]:
    excludes = exclude_hostname_tokens(path)
    negatives: list[str] = []
    positives: list[str] = []
    for host in hosts:
        h = host.strip()
        if not h:
            continue
        (negatives if h.startswith('-') else positives).append(h)
    # 排除项必须排在 hostname 最前面（Shadowrocket 2.2.76 起），原先只把
    # "列表里还没有"的排除项插到前面，已经写在中间的排除项会留在原位而失效。
    have = {h.lower() for h in negatives}
    out = [tok for tok in excludes if tok.lower() not in have]
    return out + negatives + positives
