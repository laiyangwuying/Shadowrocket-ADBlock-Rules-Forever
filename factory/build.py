#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""统一构建入口：vendor 拉取 → ad/gfw 并行 → 生成 conf。"""

from __future__ import annotations

import argparse
import os
import sys
import time

# 构建产物中的时间戳统一使用北京时间（CI runner 默认 UTC）
os.environ['TZ'] = 'Asia/Shanghai'
if hasattr(time, 'tzset'):
    time.tzset()

from build_util import RESULTANT_DIR, atomic_write, log, read_entries, run_parallel

import ad
import ad_cats_team
import ad_module
import audit_ad_dns
import audit_sr
import build_confs
import fetch_vendor_modules
import gfwlist
import sanitize_modules
import vendor_scripts
import lazy_deploy
import qr_figure

_AD_COVERAGE_GAP_THRESHOLD = 500


def _coverage_gap(ad_stats: dict) -> int:
    return ad_stats.get('coverage_gap', 0)


def _write_build_summary(stats: dict, elapsed: float) -> None:
    ad = stats.get('ad') or {}
    bc = stats.get('build_confs') or {}
    vs = stats.get('vendor_scripts') or {}
    lines = [
        f'# build time: {time.strftime("%Y-%m-%d %H:%M:%S")}',
        f'total_sec: {elapsed:.1f}',
        f'vendor_sec: {stats.get("vendor_sec", 0):.1f}',
        f'vendor_scripts_sec: {stats.get("vendor_scripts_sec", 0):.1f}',
        f'parallel_sec: {stats.get("parallel_sec", 0):.1f}',
        f'confs: {bc.get("confs", 0)}',
        f'ad entries: {ad.get("domains", 0)}',
        f'ad host wildcards: {ad.get("host_patterns", 0)}',
        f'ad keywords: {ad.get("keywords", 0)}',
        f'ad idna skipped: {ad.get("idna_skipped", 0)}',
        f'ad dns rule lines: {ad.get("dns_rule_lines", 0)}',
        f'ad pipe eligible: {ad.get("pipe_eligible", 0)}',
        f'ad scoped skipped: {ad.get("scoped_skipped", 0)}',
        f'ad coverage gap: {_coverage_gap(ad)}',
        f'ad httpdns ip: {ad.get("httpdns_ip", 0)}',
        f'ad httpdns domain: {ad.get("httpdns_domain", 0)}',
        f'adblock hosts added: {ad.get("adblock_hosts", 0)} (+{ad.get("adblock_ip_hosts", 0)} ip)',
        f'adblock exceptions applied: {ad.get("adblock_exceptions", 0)}',
        f'ad dns audit missing: {(stats.get("audit_ad_dns") or {}).get("missing_count", 0)}',
        f'sr compliance issues: {(stats.get("audit_sr") or {}).get("issue_count", 0)}',
        f'manual_reject skipped (in rule-set): {bc.get("manual_reject_skipped", 0)}',
        f'cats-team rewrite: {(stats.get("ad_cats_team") or {}).get("rewrites", 0)}',
        f'cats-team dropped dns-dup/path: {(stats.get("ad_cats_team") or {}).get("skipped_dns_dup", 0)}' f'/{(stats.get("ad_cats_team") or {}).get("skipped_path_dead", 0)}',
        f'gfw entries: {(stats.get("gfwlist") or {}).get("rules", 0)}',
        f'gfw sources: {(stats.get("gfwlist") or {}).get("sources", 0)}/2',
        f'gfw china-direct dropped: {(stats.get("gfwlist") or {}).get("china_dropped", 0)}',
        f'vendor_scripts mapped: {vs.get("mapped", 0)}',
        f'vendor_scripts modules rewritten: {vs.get("modules_rewritten", 0)}',
        f'vendor_scripts local files: {vs.get("local_scripts", 0)}',
        f'remote modules fetched: {(stats.get("fetch_modules") or {}).get("module_ok", 0)}/{(stats.get("fetch_modules") or {}).get("module_total", 0)}',
        f'sanitize_modules changed: {(stats.get("sanitize_modules") or {}).get("changed", 0)}',
        f'sanitize_modules dropped rules: {(stats.get("sanitize_modules") or {}).get("rules", 0)}',
        f'sanitize_modules dropped mitm: {(stats.get("sanitize_modules") or {}).get("mitm_hosts", 0)}',
    ]
    existing = RESULTANT_DIR / 'build_summary.txt'
    if existing.is_file():
        extra = [
            line
            for line in existing.read_text(encoding='utf-8').splitlines()
            if line.startswith('rule_set_url:')
        ]
        lines.extend(extra)
    atomic_write(existing, '\n'.join(lines) + '\n')


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description='Shadowrocket 规则构建')
    parser.add_argument(
        '--serial',
        action='store_true',
        help='禁用 ad/gfw 并行（调试用）',
    )
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    stats: dict = {}

    log('=== build start ===')

    log('[vendor] start')
    t_v = time.perf_counter()
    stats['fetch_modules'] = fetch_vendor_modules.main()
    stats['vendor_sec'] = time.perf_counter() - t_v
    fm = stats['fetch_modules']
    log(
        f'[vendor] done in {stats["vendor_sec"]:.1f}s '
        f'(module {fm.get("module_ok", 0)}/{fm.get("module_total", 0)})'
    )

    log('[sanitize_modules] start')
    t_san = time.perf_counter()
    stats['sanitize_modules'] = sanitize_modules.build()
    stats['sanitize_modules_sec'] = time.perf_counter() - t_san
    sm = stats['sanitize_modules']
    log(
        f'[sanitize_modules] done in {stats["sanitize_modules_sec"]:.1f}s '
        f'(changed {sm.get("changed", 0)}, '
        f'dropped rules={sm.get("rules", 0)} mitm={sm.get("mitm_hosts", 0)})'
    )

    log('[vendor_scripts] start')
    t_s = time.perf_counter()
    stats['vendor_scripts'] = vendor_scripts.build()
    stats['vendor_scripts_sec'] = time.perf_counter() - t_s
    log(f'[vendor_scripts] done in {stats["vendor_scripts_sec"]:.1f}s')

    # 脚本镜像会改写 module 正文；再清洗一次，避免日更模块把已剔除脚本带回来
    stats['sanitize_modules_after_scripts'] = sanitize_modules.build()

    if args.serial:
        stats['ad'] = ad.build()
        stats['gfwlist'] = gfwlist.build()
    else:
        log('[ad+gfwlist] parallel start')
        t_p = time.perf_counter()
        parallel = run_parallel({'ad': ad.build, 'gfwlist': gfwlist.build})
        stats.update(parallel)
        stats['parallel_sec'] = time.perf_counter() - t_p
        log(f'[ad+gfwlist] parallel done in {stats["parallel_sec"]:.1f}s')

    stats['audit_ad_dns'] = audit_ad_dns.audit()
    audit_missing = stats['audit_ad_dns'].get('missing_count', 0)

    stats['ad_cats_team'] = ad_cats_team.build()
    stats['ad_module'] = ad_module.build()
    stats['build_confs'] = build_confs.build()

    stats['audit_sr'] = audit_sr.audit()
    audit_sr_issues = stats['audit_sr'].get('issue_count', 0)
    stats['lazy'] = lazy_deploy.publish()
    stats['qr_figure'] = qr_figure.build()

    gap = _coverage_gap(stats.get('ad') or {})
    if gap > _AD_COVERAGE_GAP_THRESHOLD:
        log(
            f'WARNING: ad.rule-set coverage gap {gap} exceeds threshold '
            f'{_AD_COVERAGE_GAP_THRESHOLD}'
        )

    elapsed = time.perf_counter() - t0
    _write_build_summary(stats, elapsed)
    log(f'=== build finished in {elapsed:.1f}s ===')
    if audit_missing:
        log(f'ERROR: ad.rule-set missing {audit_missing} dns.txt outputs')
        return 1
    if audit_sr_issues:
        log(f'ERROR: Shadowrocket compliance audit failed ({audit_sr_issues} issues)')
        return 1
    return 1 if gap > _AD_COVERAGE_GAP_THRESHOLD else 0


if __name__ == '__main__':
    raise SystemExit(main())
