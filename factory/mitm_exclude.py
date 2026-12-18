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
    seen = {h.strip().lower() for h in hosts if h.strip()}
    out = [tok for tok in excludes if tok.lower() not in seen]
    for host in hosts:
        h = host.strip()
        if h:
            out.append(h)
    return out
