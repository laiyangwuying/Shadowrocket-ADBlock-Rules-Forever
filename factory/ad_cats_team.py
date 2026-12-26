# -*- coding: utf-8 -*-
"""拉取 Cats-Team AdRules，生成 Shadowrocket URL Rewrite。

转换结果绝大多数是 `^https?://host reject` 这类**仅主机名**模式：Shadowrocket
从 SNI/CONNECT 就能拿到主机名并直接 reject，不需要 MITM 解密（只有要匹配路径的
规则才依赖解密）。所以过滤判据不是 MITM 覆盖，而是**与 DNS 级 ad.rule-set 是否重复**：
域名已被 ad.rule-set 的 REJECT 拦下时 rewrite 只是第二道重复防线，丢弃以控制模块
体积；未被覆盖的必须保留，否则该广告域名彻底无人拦。
"""

from __future__ import annotations

import re
import time
from typing import Set

from ad import dns_outputs_covers, load_rule_set_coverage
from ad_block_util import (
    is_dedicated_module_abp_rule,
    is_dedicated_module_rewrite,
    parse_mitm_hostname_value,
)
from ad_filters import iter_filter_rules
from dedicated_modules import get_dedicated_module_index
from ad_rewrite import (
    abp_network_rule_to_rewrite,
    rewrite_pattern_key,
    static_rewrite_keys,
)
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


_LITERAL_PREFIX_RE = re.compile(r'^\(\[\\w-\]\+\\\.\)\*')
_REJECT_TAIL_RE = re.compile(r'\s+-?\s*reject(-200)?$', re.I)


def _rewrite_host_path(rewrite: str) -> tuple[str | None, bool]:
    r"""取 host，并判定该规则是否要求匹配 URL 路径。

    不能复用 _rewrite_host 的结果判路径：它的字符类含反斜杠，会把路径分隔符
    `\/` 的那个 `\` 吞进 host，使剩余部分以 `/` 开头、看不出存在路径。
    host 本身是正则字符类（如 `[0-9a-f]{10}\.`）时返回剥掉转义的伪主机名，
    这类规则必然带路径，按不可生效处理。
    """
    pat = _REJECT_TAIL_RE.sub('', rewrite.strip())
    i = pat.find('\\/\\/')
    if i < 0:
        return None, False
    rest = _LITERAL_PREFIX_RE.sub('', pat[i + 4:])
    j = rest.find('\\/')
    host = (rest if j < 0 else rest[:j]).replace('\\', '').replace('*', '').lower()
    return (host or None), (j >= 0)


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
    # 静态模板写 `x - reject` / `x - reject-dict`，生成规则是 `x reject`，
    # 原样比对恒不相等（实测交集 0），去重分支形同虚设。两侧先归一化。
    static_keys = {rewrite_pattern_key(k) for k in static_rewrite_keys()}
    mitm = _mitm_hosts()
    dns_suffix, dns_exact, dns_wild = load_rule_set_coverage()
    text = fetch_text(CATS_TEAM_RULES_URL)
    rewrites: Set[str] = set()
    skipped_replace = 0
    skipped_dup = 0
    skipped_other = 0
    skipped_dns_dup = 0
    skipped_path_dead = 0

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
        if rewrite_pattern_key(rewrite) in static_keys or rewrite in rewrites:
            skipped_dup += 1
            continue
        host, has_path = _rewrite_host_path(rewrite)
        if host and has_path and not (mitm and _host_in_mitm(host, mitm)):
            # 要匹配 URL 路径：不解密就拿不到路径，非 MITM 域名的规则永不命中
            skipped_path_dead += 1
            continue
        if (
            host
            and not has_path
            and mitm
            and dns_outputs_covers(host, dns_suffix, dns_exact, dns_wild)
        ):
            # 仅主机名规则本来能生效，但 DNS 级 ad.rule-set 已 REJECT 同一域名
            skipped_dns_dup += 1
            continue
        rewrites.add(rewrite)

    header = (
        f'# Cats-Team AdRules @ {time.strftime("%Y-%m-%d %H:%M:%S")}\n'
        f'# source: {CATS_TEAM_RULES_URL}\n'
        f'# 剔除 DNS 级 ad.rule-set 已覆盖 {skipped_dns_dup} 条、'
        f'# 剔除需解密却不在 MITM 名单的路径规则 {skipped_path_dead} 条\n'
    )
    body = '\n'.join(sorted(rewrites)) + '\n'
    atomic_write(_OUTPUT, header + body)
    log(
        f'ad_cats_team: {len(rewrites)} rewrite lines '
        f'({skipped_dup} dup static, {skipped_replace} $replace, '
        f'{skipped_other} other skipped, {skipped_dns_dup} dns-dup, '
        f'{skipped_path_dead} path-undecryptable dropped)'
    )
    return {
        'rewrites': len(rewrites),
        'skipped_dup': skipped_dup,
        'skipped_replace': skipped_replace,
        'skipped_other': skipped_other,
        'skipped_dns_dup': skipped_dns_dup,
        'skipped_path_dead': skipped_path_dead,
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
