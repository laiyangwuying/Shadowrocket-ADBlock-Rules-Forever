#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从上游模块挑选可安全并入的 rewrite 规则。

安全条件（全部满足才收）：
  1. 目标域名已在我们自己的 MITM 名单里（不新增解密范围，零证书风险）
  2. 规则路径含明确广告特征词（ad/commercial/banner/splash/promote/...）
  3. 规则不是 302 跳转、不涉及登录/支付/配置等关键路径

用法：
  python3 tools/merge_upstream_rules.py <上游 .module 路径> [--dry-run]
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
OUR_MODULE = REPO / 'module' / 'AdBlock.module'
OUR_MITM = REPO / 'factory' / 'template' / 'adblock_mitm_hosts.txt'

# 路径里出现这些词才算「广告接口」
AD_MARKERS = (
    'ad', 'ads', 'advert', 'advertisement', 'commercial', 'banner', 'splash',
    'launch', 'promo', 'promotion', 'popup', 'popover', 'float_window',
    'recommend', 'guide', 'marketing', 'track', 'report', 'metric',
    'sponsor', 'splashscreen', 'startpicture', 'welcome', 'ecom', 'bazaar',
)

# 命中这些词就跳过（关键功能，宁可不拦）
DANGER_MARKERS = (
    'login', 'logout', 'auth', 'oauth', 'token', 'password', 'pay',
    'payment', 'order', 'checkout', 'captcha', 'verify', 'sms', 'otp',
    'wallet', 'balance', 'transfer', 'config?', '/config', 'bootstrap',
    'upgrade', 'download', 'install',
)

_HOST_RE = re.compile(r'^\^https\?:?//([^/\s]+)', re.I)


def _clean(s: str) -> str:
    return s.replace('\\.', '.').replace('\\/', '/').rstrip('\\').lower()


def load_mitm_hosts() -> set[str]:
    text = OUR_MITM.read_text(encoding='utf-8')
    raw = text.split('=', 1)[1]
    hosts = set()
    for h in raw.split(','):
        h = h.strip().lower()
        if h:
            hosts.add(h.lstrip('*.'))
    return hosts


def rewrite_host(line: str) -> str | None:
    # 先把 \/ 和 \. 还原，再统一提取 host
    flat = line.replace('\\/', '/').replace('\\.', '.')
    m = _HOST_RE.search(flat)
    return _clean(m.group(1)) if m else None


def host_in_mitm(host: str, hosts: set[str]) -> bool:
    parts = host.split('.')
    for i in range(len(parts)):
        if '.'.join(parts[i:]) in hosts:
            return True
    return False


def wildcard_mitm_hosts() -> list[str]:
    """我们的 MITM 名单里带 * 或 ? 的条目，按通配匹配。"""
    text = OUR_MITM.read_text(encoding='utf-8')
    raw = text.split('=', 1)[1]
    return [h.strip().lower() for h in raw.split(',') if h.strip() and ('*' in h or '?' in h)]


def matches_wildcard(host: str, patterns: list[str]) -> bool:
    for p in patterns:
        rx = '^' + re.escape(p).replace(r'\*', '.*').replace(r'\?', '.') + '$'
        if re.match(rx, host):
            return True
    return False


def is_ad_path(line: str) -> bool:
    body = line.lower()
    return any(m in body for m in AD_MARKERS)


def is_dangerous(line: str) -> bool:
    body = line.lower()
    return any(m in body for m in DANGER_MARKERS)


def is_redirect(line: str) -> bool:
    return bool(re.search(r'\s(302|307)\s*$', line.strip()))


def extract_rewrite_section(path: Path) -> list[str]:
    text = path.read_text(encoding='utf-8-sig', errors='replace')
    if '[URL Rewrite]' not in text:
        return []
    sec = text.split('[URL Rewrite]', 1)[1]
    nxt = re.search(r'^\[[^\]]+\]', sec, re.M)
    if nxt:
        sec = sec[:nxt.start()]
    return [
        l.strip()
        for l in sec.splitlines()
        if l.strip() and l.strip().startswith('^https')
    ]


def our_rewrites() -> set[str]:
    return set(extract_rewrite_section(OUR_MODULE))


def pick(upstream: Path) -> tuple[list[str], dict[str, int]]:
    hosts = load_mitm_hosts()
    wildcards = wildcard_mitm_hosts()
    ours = our_rewrites()
    stats = {'total': 0, 'dup': 0, 'no_mitm': 0, 'not_ad': 0,
             'danger': 0, 'redirect': 0, 'picked': 0}
    out: list[str] = []
    seen: set[str] = set()

    for line in extract_rewrite_section(upstream):
        stats['total'] += 1
        if line in ours or line in seen:
            stats['dup'] += 1
            continue
        host = rewrite_host(line)
        if not host or not (host_in_mitm(host, hosts) or matches_wildcard(host, wildcards)):
            stats['no_mitm'] += 1
            continue
        if is_redirect(line):
            stats['redirect'] += 1
            continue
        if is_dangerous(line):
            stats['danger'] += 1
            continue
        if not is_ad_path(line):
            stats['not_ad'] += 1
            continue
        out.append(line)
        seen.add(line)
        stats['picked'] += 1
    return out, stats


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument('upstream', type=Path)
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--out', type=Path, default=Path('/tmp/merged_rules.txt'))
    args = ap.parse_args()

    picked, stats = pick(args.upstream)
    for k, v in stats.items():
        print(f'  {k:10} {v}')
    print(f'\n可并入 {len(picked)} 条')

    if not args.dry_run:
        args.out.write_text('\n'.join(picked) + '\n', encoding='utf-8')
        print(f'已写入 {args.out}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
