# -*- coding: utf-8 -*-
"""生成 module/AdBlock.module（静态 App 规则 + 过滤器 URL Rewrite）。"""

from __future__ import annotations

import time
from pathlib import Path

from ad_block_util import (
    count_dedicated_module_rewrite_leaks,
    dedicated_module_sources_summary,
    filter_dedicated_module_mitm_hosts,
    merge_rewrite_bodies,
    normalize_rewrite_body,
    parse_mitm_hostname_value,
    rewrite_lines_from_list_file,
    strip_dedicated_module_rewrite_body,
)
from ad_cats_team import _host_in_mitm, _rewrite_host
from dedicated_modules import _matches_core_googlevideo_probe, get_dedicated_module_index
from build_util import FACTORY_ROOT, RESULTANT_DIR, atomic_write, log
from mitm_exclude import prepend_mitm_excludes

REPO_ROOT = FACTORY_ROOT.parent
MODULE_PATH = REPO_ROOT / 'module' / 'AdBlock.module'
TEMPLATE_DIR = FACTORY_ROOT / 'template'
_CATS_MARKER = '# --- Cats-Team AdRules（自动生成）---'
_CATS_SOURCE = (
    'https://github.com/Cats-Team/AdRules/blob/main/adblock.txt'
)


def _read_optional(path: Path) -> str:
    if not path.is_file():
        return ''
    return path.read_text(encoding='utf-8')


def _rule_host(line: str) -> str | None:
    # _rewrite_host 只认转义写法 `\/\/`。原先先把 `\/` 还原成 `/` 再传进去，
    # 那次调用恒返回 None；这里还原后重新转义，使带 `//` 未转义写法也能解析出主机，
    # 否则这类行拿不到 host、不会被 MITM 覆盖检查过滤。
    flat = (
        line.replace(r'\d', '0')
        .replace(r'\w', 'x')
        .replace(r'\.', '.')
        .replace(r'\/', '/')
    )
    return _rewrite_host(flat.replace('/', '\\/')) or _rewrite_host(line)


def _filter_mitm_template(text: str, mitm_hosts: list[str]) -> str:
    kept: list[str] = []
    for raw in text.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith('#'):
            kept.append(raw)
            continue
        host = _rule_host(stripped)
        # 解析不出完整域名时保留模板行，避免 interface\d? 这类写法被误丢
        if host and '.' in host and mitm_hosts and not _host_in_mitm(host, mitm_hosts):
            continue
        kept.append(raw)
    while kept and not kept[-1].strip():
        kept.pop()
    return '\n'.join(kept)


def _section_has_rules(text: str) -> bool:
    return any(
        line.strip() and not line.strip().startswith('#')
        for line in text.splitlines()
    )


def _cats_team_rewrite_block() -> str:
    lines = rewrite_lines_from_list_file(RESULTANT_DIR / 'cats_team_rewrite.list')
    if not lines:
        return ''
    return f'{_CATS_MARKER}\n# {_CATS_SOURCE}\n' + '\n'.join(lines)


def build() -> dict:
    get_dedicated_module_index.cache_clear()
    dedicated_sources = dedicated_module_sources_summary()

    static = strip_dedicated_module_rewrite_body(
        normalize_rewrite_body(_read_optional(TEMPLATE_DIR / 'adblock_rewrite_static.txt'))
    )
    rewrite_body = merge_rewrite_bodies(static, _cats_team_rewrite_block())
    rewrite_body = '\n'.join(
        line
        for line in rewrite_body.splitlines()
        if not line.strip()
        or line.strip().startswith('#')
        or not _matches_core_googlevideo_probe(line)
    )
    mitm_hosts = filter_dedicated_module_mitm_hosts(
        parse_mitm_hostname_value(_read_optional(TEMPLATE_DIR / 'adblock_mitm_hosts.txt'))
    )
    mitm_host_list = [h.strip() for h in mitm_hosts.split(',') if h.strip()]
    mitm_tokens = prepend_mitm_excludes(mitm_host_list)
    mitm_raw = (
        f'hostname = %APPEND% {",".join(mitm_tokens)}' if mitm_tokens else ''
    )
    map_local = _filter_mitm_template(
        _read_optional(TEMPLATE_DIR / 'adblock_map_local.txt'),
        [h.lower() for h in mitm_host_list],
    )
    body_rewrite = _filter_mitm_template(
        _read_optional(TEMPLATE_DIR / 'adblock_body_rewrite.txt'),
        [h.lower() for h in mitm_host_list],
    )

    parts = [
        '#!name= NoAd',
        '#!desc= 广告屏蔽（Cats-Team + App 静态/MITM）；油管/滴滴/小红书见专用模块',
        '#!homepage=https://github.com/laiyangwuying/Shadowrocket-ADBlock-Rules-Forever',
        '#!author= Tartarus2014 + build',
        '#!icon= https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Advertising.png',
        f'#!date= {time.strftime("%Y-%m-%d %H:%M:%S")}',
        '',
        '[URL Rewrite]',
        rewrite_body,
        '',
    ]
    if _section_has_rules(map_local):
        parts.extend(['[Map Local]', map_local, ''])
    if _section_has_rules(body_rewrite):
        parts.extend(['[Body Rewrite]', body_rewrite, ''])
    parts.extend(
        [
            '[MITM]',
            mitm_raw or 'hostname = %APPEND% example.com',
            '',
        ]
    )

    content = '\n'.join(parts)
    leaked = count_dedicated_module_rewrite_leaks(rewrite_body)
    if leaked:
        log(f'ad_module: WARN {leaked} dedicated-module rewrite conflicts remain')
    atomic_write(MODULE_PATH, content)
    log(
        f'ad_module: wrote {MODULE_PATH.relative_to(REPO_ROOT)} '
        f'(excluded by {dedicated_sources})'
    )
    return {
        'module': str(MODULE_PATH.name),
        'dedicated_leaked': leaked,
        'dedicated_sources': dedicated_sources,
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
