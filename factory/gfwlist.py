# -*- coding: utf-8 -*-
#
# 下载并解析 GFW / 代理域名列表
# resultant/gfw.list：FULL: → DOMAIN；其余 → DOMAIN-SUFFIX
# 数据源：github.com/Loyalsoldier/v2ray-rules-dat
# proxy-list 里未进入 gfw.txt、但属于国内直连的域名会剔除，避免黑名单配置把它们送去代理。
# 三星相关域名在构建时从代理名单剔除，黑名单配置走直连；广告拦截仍由广告规则处理。
# Apple 国家域同样在构建时剔除；被代理父域盖住的国内子域写入 auto_direct.list，构建配置时提前直连。
#

from __future__ import annotations

import re
from typing import List, Set

from build_util import FACTORY_ROOT, RESULTANT_DIR, atomic_write, fetch_text, fetch_text_parallel, log, read_entries
from idna_util import drain_corrections, normalize_list_entry, write_corrections_log

GFW_BLOCK_URL = 'https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/gfw.txt'
GFW_PROXY_URL = 'https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt'
GFW_URLS = [GFW_BLOCK_URL, GFW_PROXY_URL]
# 允许的最大跌幅：日常漂移在 1% 内，缺源或格式突变会远超这个量级
_GFW_SHRINK_FLOOR = 0.9
CHINA_LIST_URLS = [
    'https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf',
    'https://cdn.jsdelivr.net/gh/felixonmars/dnsmasq-china-list@master/accelerated-domains.china.conf',
]
CHINA_SNAPSHOT_PATH = FACTORY_ROOT / 'template' / 'china_direct.list'

_FULL_MARK = 'FULL:'
unhandle_rules: List[str] = []


def clear_format(rule: str) -> list[str]:
    rules: list[str] = []
    for raw in rule.splitlines():
        row = raw.strip()
        if (
            not row
            or row.startswith('!')
            or row.startswith('@@')
            or row.startswith('[AutoProxy')
            or row.lower().startswith('regexp:')
        ):
            continue

        row = re.sub(r'^\|?https?://', '', row)
        row = re.sub(r'^\|\|', '', row)

        is_full_host = bool(re.match(r'(?i)^full:', row))
        if is_full_host:
            row = re.sub(r'(?i)^full:', '', row)
        elif re.match(r'(?i)^domain:', row):
            row = re.sub(r'(?i)^domain:', '', row)

        if not is_full_host:
            row = row.lstrip('.*')

        row = row.rstrip('/^*')
        if not row or row.lower().startswith('regexp:'):
            continue

        rules.append(_FULL_MARK + row if is_full_host else row)
    return rules


_REGEX_EXCLUDE_RE = re.compile(r'[\\^$*+?()\[\]{}|]')


def _is_regex_exclude(entry: str) -> bool:
    """含正则元字符的条目按正则处理，否则视为字面域名（避免 re.error 与误匹配）。"""
    return bool(_REGEX_EXCLUDE_RE.search(entry))


def _compile_regex_excludes(excludes: list[str]) -> list[re.Pattern]:
    compiled: list[re.Pattern] = []
    for pat in excludes:
        try:
            compiled.append(re.compile(pat))
        except re.error:
            log(f'gfwlist: 忽略无法编译的排除正则 → {pat!r}')
    return compiled


def filtrate_rules(rules: list[str], excludes: list[str]) -> list[str]:
    literal_excludes = {e for e in excludes if not _is_regex_exclude(e)}
    regex_excludes = _compile_regex_excludes(
        [e for e in excludes if _is_regex_exclude(e)]
    )

    ret: Set[str] = set()

    for rule in rules:
        canonical = normalize_list_entry(rule, full_mark=_FULL_MARK, source='gfwlist')
        if canonical is None:
            unhandle_rules.append(rule)
            continue

        body = canonical[len(_FULL_MARK):] if canonical.startswith(_FULL_MARK) else canonical
        if body in literal_excludes or any(
            body.endswith('.' + e) for e in literal_excludes
        ):
            continue
        if any(rx.search(body) for rx in regex_excludes):
            continue
        ret.add(canonical)

    return sorted(ret)


def _host_body(entry: str) -> str:
    return entry[len(_FULL_MARK):] if entry.startswith(_FULL_MARK) else entry


def _suffix_covered(host: str, suffixes: set[str]) -> bool:
    labels = host.split('.')
    for i in range(len(labels)):
        if '.'.join(labels[i:]) in suffixes:
            return True
    return False


def parse_china_domains(text: str) -> set[str]:
    domains: set[str] = set()
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('server=/'):
            parts = line.split('/')
            host = parts[1].strip().lower().rstrip('.') if len(parts) >= 2 else ''
        else:
            host = line.lower().rstrip('.')
        if host and re.match(r'^[a-z0-9.-]+$', host):
            domains.add(host)
    return domains


def fetch_china_domains() -> set[str]:
    last_exc: Exception | None = None
    for url in CHINA_LIST_URLS:
        try:
            text = fetch_text(url)
            domains = parse_china_domains(text)
            if len(domains) < 1000:
                raise RuntimeError(f'china-list 条目过少: {len(domains)}')
            snapshot = '\n'.join(sorted(domains)) + '\n'
            if (
                not CHINA_SNAPSHOT_PATH.is_file()
                or CHINA_SNAPSHOT_PATH.read_text(encoding='utf-8') != snapshot
            ):
                atomic_write(CHINA_SNAPSHOT_PATH, snapshot)
            return domains
        except Exception as exc:
            last_exc = exc
            log(f'gfwlist: china-list fetch failed {url}: {exc}')
    if CHINA_SNAPSHOT_PATH.is_file():
        log(f'gfwlist: china-list fetch failed, use snapshot ({last_exc})')
        return parse_china_domains(CHINA_SNAPSHOT_PATH.read_text(encoding='utf-8'))
    raise RuntimeError(f'china-list fetch failed and no snapshot: {last_exc}')


def drop_china_direct(rules: list[str], blocked_rules: list[str], china_domains: set[str]) -> tuple[list[str], int]:
    """proxy-list 误伤的国内直连域名不进黑名单代理；gfw.txt 被墙域名仍保留。"""
    blocked_suffix: set[str] = set()
    blocked_full: set[str] = set()
    for raw in blocked_rules:
        canonical = normalize_list_entry(raw, full_mark=_FULL_MARK, source='gfwlist-block')
        if canonical is None:
            continue
        if canonical.startswith(_FULL_MARK):
            blocked_full.add(canonical[len(_FULL_MARK):])
        else:
            blocked_suffix.add(canonical)

    # china-list 含 top/wang 等裸 TLD，不能按整后缀剔除，否则会把未入 gfw.txt 的代理域名一并放直连
    china_suffixes = {d for d in china_domains if '.' in d}

    kept: list[str] = []
    dropped = 0
    for rule in rules:
        host = _host_body(rule)
        blocked = host in blocked_full or _suffix_covered(host, blocked_suffix)
        china = host == 'cn' or host.endswith('.cn') or _suffix_covered(host, china_suffixes)
        if china and not blocked:
            dropped += 1
            continue
        kept.append(rule)
    return kept, dropped


# 名称不含 samsung 的三星自有域名；带 samsung 的标签在构建时按关键字剔除
_SAMSUNG_ALIASES = {
    'galaxyappstore.com',
    'galaxymobile.jp',
    'game-platform.net',
    'knoxemm.com',
    'ospserver.net',
    'smartthings.com',
    'xn--cg4bki',
}


def _is_samsung_host(host: str) -> bool:
    host = host.lower().rstrip('.')
    if host in _SAMSUNG_ALIASES or any(host.endswith('.' + alias) for alias in _SAMSUNG_ALIASES):
        return True
    if host == 'samsung' or host.endswith('.samsung'):
        return True
    return any('samsung' in label for label in host.split('.'))


def drop_samsung(rules: list[str]) -> tuple[list[str], int]:
    """三星域名不进黑名单代理；每日构建按当前上游名单自动剔除。"""
    kept: list[str] = []
    dropped = 0
    for rule in rules:
        if _is_samsung_host(_host_body(rule)):
            dropped += 1
            continue
        kept.append(rule)
    return kept, dropped


# v2fly icloud / itunes 中的官方国家域；icloud.com、itunes.com 已由排除名单处理
_APPLE_COUNTRY_SUFFIXES = {
    'icloud.ch',
    'icloud.de',
    'icloud.ee',
    'icloud.fi',
    'icloud.fr',
    'icloud.hu',
    'icloud.ie',
    'icloud.is',
    'icloud.jp',
    'icloud.lv',
    'icloud.om',
    'icloud.org',
    'icloud.pt',
    'icloud.ro',
    'icloud.se',
    'icloud.si',
    'icloud.sk',
    'icloud.vn',
    'itunes.ca',
    'itunes.co',
    'itunes.co.th',
    'itunes.hk',
    'itunes.mx',
    'itunes.org',
    'itunes.rio',
    'itunes.us',
}


def _is_apple_country_host(host: str) -> bool:
    host = host.lower().rstrip('.')
    return host in _APPLE_COUNTRY_SUFFIXES or any(
        host.endswith('.' + suffix) for suffix in _APPLE_COUNTRY_SUFFIXES
    )


def drop_apple_country(rules: list[str]) -> tuple[list[str], int]:
    """Apple 官方国家域不进黑名单代理。"""
    kept: list[str] = []
    dropped = 0
    for rule in rules:
        if _is_apple_country_host(_host_body(rule)):
            dropped += 1
            continue
        kept.append(rule)
    return kept, dropped


def _blocked_sets(blocked_rules: list[str]) -> tuple[set[str], set[str]]:
    blocked_suffix: set[str] = set()
    blocked_full: set[str] = set()
    for raw in blocked_rules:
        canonical = normalize_list_entry(raw, full_mark=_FULL_MARK, source='gfwlist-block')
        if canonical is None:
            continue
        if canonical.startswith(_FULL_MARK):
            blocked_full.add(canonical[len(_FULL_MARK):])
        else:
            blocked_suffix.add(canonical)
    return blocked_full, blocked_suffix


def china_parent_direct_hosts(
    gfw_rules: list[str],
    blocked_rules: list[str],
    china_domains: set[str],
    extra_proxy_suffixes: set[str] | None = None,
) -> list[str]:
    """国内子域被代理父域盖住时，单独直连，避免整站下载走节点。"""
    blocked_full, blocked_suffix = _blocked_sets(blocked_rules)
    proxy_suffixes = {
        _host_body(rule) for rule in gfw_rules if not rule.startswith(_FULL_MARK)
    }
    if extra_proxy_suffixes:
        proxy_suffixes |= extra_proxy_suffixes

    hosts: list[str] = []
    for host in sorted(china_domains):
        if '.' not in host:
            continue
        if host in blocked_full or _suffix_covered(host, blocked_suffix):
            continue
        labels = host.split('.')
        covered = False
        for i in range(len(labels)):
            suffix = '.'.join(labels[i:])
            if suffix in proxy_suffixes and suffix != host:
                covered = True
                break
        if covered:
            hosts.append(host)
    return hosts


def build() -> dict:
    global unhandle_rules
    unhandle_rules = []

    texts = fetch_text_parallel(GFW_URLS, ignore_errors=True)
    missing = [u for u in GFW_URLS if u not in texts]
    if missing:
        # 是否允许降级交给下面的幅度闸门判断，不在这里硬编码主次：
        # proxy-list 实测占合并结果 83.4%，gfw.txt 占 16.6%，缺任意一条都够掏空名单
        log('gfwlist: 拉取失败的源 ' + ', '.join(missing))
    blocked_rules = filtrate_rules(
        clear_format(texts.get(GFW_BLOCK_URL, '')), []
    )
    rules = filtrate_rules(
        clear_format(
            texts.get(GFW_BLOCK_URL, '') + texts.get(GFW_PROXY_URL, '')
        ),
        [],
    )
    china_domains = fetch_china_domains()
    rules, china_dropped = drop_china_direct(rules, blocked_rules, china_domains)
    rules, samsung_dropped = drop_samsung(rules)
    rules, apple_dropped = drop_apple_country(rules)

    excludes = read_entries(FACTORY_ROOT / 'manual_gfwlist_excludes.txt')
    rules = filtrate_rules(rules, excludes)
    rules = sorted(set(rules))

    # 幅度闸门：产出骤降说明源缺失或上游格式变了，宁可让 nightly 失败保留上一版名单，
    # 也不能推送被掏空的 gfw.list（订阅者会成片的站点直连失败）。
    prev_path = RESULTANT_DIR / 'gfw.list'
    # 首次构建或该文件被删时没有历史基准：此时不能无条件读取（read_entries 会
    # 抛 FileNotFoundError 直接崩掉构建），无基准即跳过闸门。
    prev_count = len(read_entries(prev_path)) if prev_path.is_file() else 0
    if prev_count and len(rules) < prev_count * _GFW_SHRINK_FLOOR:
        raise RuntimeError(
            f'gfw 规则数 {len(rules)} 较上次 {prev_count} 骤降逾 '
            f'{round((1 - _GFW_SHRINK_FLOOR) * 100)}%，拒绝产出'
            + (f'（失败的源 {len(missing)} 个）' if missing else '')
        )

    extra_proxy_suffixes = {
        entry.lower()
        for entry in read_entries(FACTORY_ROOT / 'manual_gfwlist.txt')
        if entry and not entry.startswith(('FULL:', 'KEYWORD:')) and '.' in entry
    }
    auto_direct = sorted(
        set(_APPLE_COUNTRY_SUFFIXES)
        | set(china_parent_direct_hosts(rules, blocked_rules, china_domains, extra_proxy_suffixes))
    )

    atomic_write(RESULTANT_DIR / 'gfw.list', '\n'.join(rules) + '\n')
    atomic_write(RESULTANT_DIR / 'auto_direct.list', '\n'.join(auto_direct) + '\n')
    atomic_write(RESULTANT_DIR / 'gfw_unhandle.log', '\n'.join(unhandle_rules) + '\n')
    write_corrections_log(
        str(RESULTANT_DIR / 'idna_corrections.log'),
        drain_corrections(),
        append=True,
    )

    log(
        f'gfwlist: {len(rules)} rules, {len(unhandle_rules)} unhandled, '
        f'china-direct dropped {china_dropped}, samsung dropped {samsung_dropped}, '
        f'apple-country dropped {apple_dropped}, auto-direct {len(auto_direct)}, '
        f'sources {len(texts)}/{len(GFW_URLS)}'
    )
    return {
        'rules': len(rules),
        'unhandled': len(unhandle_rules),
        'china_dropped': china_dropped,
        'samsung_dropped': samsung_dropped,
        'apple_dropped': apple_dropped,
        'auto_direct': len(auto_direct),
        'sources': len(texts),
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
