# -*- coding: utf-8 -*-
"""按 LOWERTOP Shadowrocket 使用手册审计构建产物合规性。"""

from __future__ import annotations

from pathlib import Path

from ad import dns_outputs_covers, load_rule_set_coverage
from build_confs import CONFS_NAMES
from build_util import FACTORY_ROOT, RESULTANT_DIR, log
from publish_urls import AD_RULE_SET_URL, GFW_RULE_SET_URL, RELEASE_RAW_BASE
from sr_policy import REJECT_EXTS

REPO_ROOT = FACTORY_ROOT.parent
MODULE_DIR = REPO_ROOT / 'module'
AD_CONF_NAMES = [
    'sr_top500_banlist_ad',
    'sr_top500_whitelist_ad',
    'sr_adb',
    'sr_direct_banad',
    'sr_proxy_banad',
    'sr_cnip_ad',
    'sr_backcn_ad',
    'sr_ad_only',
]


def _issues_from_conf(path: Path) -> list[str]:
    issues: list[str] = []
    text = path.read_text(encoding='utf-8')
    if 'DOMAIN-SET' in text and 'ad.set' in text:
        issues.append(f'{path.name}: 仍引用 DOMAIN-SET/ad.set，应改用 RULE-SET/ad.rule-set')
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith('#'):
            continue
        if s.startswith('RULE-SET,') and AD_RULE_SET_URL in s:
            if f'REJECT{REJECT_EXTS}' not in s:
                issues.append(f'{path.name}: 广告 RULE-SET 缺少 pre-matching')
        if s.startswith('RULE-SET,') and GFW_RULE_SET_URL in s:
            if not s.rstrip().endswith(',PROXY'):
                issues.append(f'{path.name}: gfw RULE-SET 策略应为 PROXY: {s[:90]}')
        if s.startswith('DOMAIN-KEYWORD,') and ',REJECT' in s.upper():
            if REJECT_EXTS not in s:
                issues.append(f'{path.name}: DOMAIN-KEYWORD REJECT 缺少 pre-matching: {s[:80]}')
        if s.startswith('IP-CIDR6'):
            issues.append(f'{path.name}: 不支持 IP-CIDR6，应改为 IP-CIDR: {s[:80]}')
    # 段必须独占一行（避免 `# [General]` 之类被误判为存在）
    sections = {line.strip() for line in text.splitlines() if line.strip().startswith('[')}
    if '[General]' not in sections:
        issues.append(f'{path.name}: 缺少 [General] 段（update-url / 全局开关均失效）')
    elif 'always-reject-url-rewrite = true' not in text:
        issues.append(f'{path.name}: 缺少 always-reject-url-rewrite（模块 REJECT 需配置模式外生效）')
    if '[General]' in sections:
        # 不能对整份文本做子串匹配：sr_head.txt 的说明注释里本来就写着
        # update-url，删掉真正的配置行也照样"通过"，等于没检查。
        # 同时必须校验取值——指向别的 conf 时小火箭会整段换配置，MITM/重写全丢。
        wanted = f'{RELEASE_RAW_BASE}{path.stem}.conf'
        lines = [
            l.strip()
            for l in text.splitlines()
            if l.strip().lower().startswith('update-url')
        ]
        if not lines:
            issues.append(f'{path.name}: 缺少 update-url 配置行（客户端无法自动更新）')
        elif lines[0].split('=', 1)[-1].strip() != wanted:
            issues.append(
                f'{path.name}: update-url 与自身文件名不符，SR 会自动更新成别的配置'
                f'（MITM/重写整段丢失）: {lines[0][:110]}'
            )
    return issues


def _issues_from_rule_set(path: Path) -> list[str]:
    issues: list[str] = []
    if not path.is_file():
        issues.append('ad.rule-set: 文件不存在')
        return issues
    bad = 0
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('IP-CIDR6'):
            # Shadowrocket 不认 IP-CIDR6（见 build_confs 注释），写了也会被丢弃
            issues.append(f'ad.rule-set: 不支持 IP-CIDR6，应改为 IP-CIDR: {line[:80]}')
            continue
        if line.startswith('.') or not line.startswith('DOMAIN'):
            if not line.startswith('IP-CIDR'):
                bad += 1
                if bad <= 3:
                    issues.append(f'ad.rule-set: 非 RULE-SET 行格式: {line[:80]}')
                continue
            # IP-CIDR 行以前直接 continue，跳过了下面 REJECT / pre-matching
            # 校验；httpdns 追加的正是这类行，写错也不会报。
        if ',REJECT' not in line:
            issues.append(f'ad.rule-set: 非 REJECT 策略: {line[:80]}')
        elif REJECT_EXTS not in line:
            issues.append(f'ad.rule-set: 缺少 pre-matching: {line[:80]}')
        if line.startswith('DOMAIN-SUFFIX,') or line.startswith('DOMAIN,'):
            pass
        elif line.startswith('DOMAIN-WILDCARD,') or line.startswith('IP-CIDR'):
            pass
        else:
            issues.append(f'ad.rule-set: 未知规则类型: {line[:80]}')
    return issues


def _issues_from_modules() -> list[str]:
    issues: list[str] = []
    for path in sorted(MODULE_DIR.glob('*.module')) + sorted(MODULE_DIR.glob('*.sgmodule')) + sorted(MODULE_DIR.glob('*.srmodule')):
        text = path.read_text(encoding='utf-8', errors='replace')
        # 不能因为模块没有 [MITM] 段就整体 continue：下面的 IP-CIDR6、
        # 原子组检查与该段无关，早先因此漏掉了无 MITM 模块的非法规则。
        if '[MITM]' in text:
            mitm = text.split('[MITM]', 1)[1].split('[', 1)[0]
            if 'hostname' in mitm.lower() and '%APPEND%' not in mitm.upper():
                issues.append(f'{path.name}: [MITM] hostname 未使用 %APPEND%，可能覆盖其他模块')
        for raw in text.splitlines():
            if raw.strip().upper().startswith('IP-CIDR6'):
                issues.append(f'{path.name}: 不支持 IP-CIDR6，应改为 IP-CIDR: {raw.strip()[:80]}')
                break
        section = ''
        for raw in text.splitlines():
            s = raw.strip()
            if s.startswith('[') and s.endswith(']'):
                section = s[1:-1].strip().lower()
                continue
            if section in {'url rewrite', 'header rewrite', 'body rewrite', 'map local', 'script'} and s and not s.startswith('#') and '(?>' in s:
                issues.append(f'{path.name}: 重写正则含 JavaScript 无效原子组 (?>: {s[:80]}')
                break
    return issues


def _manual_direct_hosts() -> list[str]:
    hosts: list[str] = []
    paths = [FACTORY_ROOT / 'manual_direct.txt', RESULTANT_DIR / 'auto_direct.list']
    for path in paths:
        if not path.is_file():
            continue
        for raw in path.read_text(encoding='utf-8').splitlines():
            line = raw.strip()
            if not line or line.startswith('#') or line.startswith('KEYWORD:'):
                continue
            if line.startswith('FULL:'):
                line = line[5:].strip()
            if '.' in line and not line.replace('.', '').replace('/', '').isdigit() and ':' not in line:
                hosts.append(line.lower())
    return hosts


def _manual_proxy_hosts() -> list[str]:
    hosts: list[str] = []
    path = FACTORY_ROOT / 'manual_proxy.txt'
    if not path.is_file():
        return hosts
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#') or line.startswith('KEYWORD:'):
            continue
        if line.startswith('FULL:'):
            line = line[5:].strip()
        if '.' in line and not line.replace('.', '').replace('/', '').isdigit() and ':' not in line:
            hosts.append(line.lower())
    return hosts


def _confs_with_manual_proxy() -> list[str]:
    return sorted(
        path.stem
        for path in (FACTORY_ROOT / 'template').glob('sr_*.txt')
        if '{{manual_proxy}}' in path.read_text(encoding='utf-8')
    )


def _confs_with_manual_direct() -> list[str]:
    return sorted(
        path.stem
        for path in (FACTORY_ROOT / 'template').glob('sr_*.txt')
        if '{{manual_direct}}' in path.read_text(encoding='utf-8')
    )


def _issues_from_shadowed_direct(path: Path, hosts: list[str]) -> list[str]:
    """按 Shadowrocket 自上而下首条命中，检查 manual_direct 是否被非 DIRECT 规则抢先匹配。"""
    exact: dict[str, tuple[int, str]] = {}
    suffix: dict[str, tuple[int, str]] = {}
    keywords: list[tuple[int, str, str]] = []
    in_rule = False
    for idx, raw in enumerate(path.read_text(encoding='utf-8').splitlines()):
        s = raw.strip()
        if s.startswith('['):
            in_rule = s == '[Rule]'
            continue
        if not in_rule or not s or s.startswith('#'):
            continue
        parts = [p.strip() for p in s.split(',')]
        if len(parts) < 3 or parts[2].upper() == 'REJECT':
            continue
        kind, value, policy = parts[0].upper(), parts[1].lower(), parts[2].upper()
        entry = (idx, f'{kind},{value},{policy}')
        if kind == 'DOMAIN':
            exact.setdefault(value, entry)
        elif kind == 'DOMAIN-SUFFIX':
            suffix.setdefault(value, entry)
        elif kind == 'DOMAIN-KEYWORD':
            keywords.append((idx, value, entry[1]))

    issues: list[str] = []
    for host in hosts:
        candidates: list[tuple[int, str]] = []
        if host in exact:
            candidates.append(exact[host])
        labels = host.split('.')
        for i in range(len(labels)):
            hit = suffix.get('.'.join(labels[i:]))
            if hit:
                candidates.append(hit)
        candidates.extend((idx, rule) for idx, kw, rule in keywords if kw in host)
        if not candidates:
            continue
        _, first = min(candidates)
        if not first.endswith(',DIRECT'):
            issues.append(f'{path.name}: manual_direct {host} 被 {first} 抢先匹配')
    return issues


def _issues_from_shadowed_proxy(path: Path, hosts: list[str]) -> list[str]:
    """按首条命中检查 manual_proxy 是否被更早的**非 REJECT** 规则抢先。

    注意不能把 REJECT 算作遮蔽：README 的优先级是 广告/manual_reject >
    manual_direct > manual_proxy，manual_proxy 里本就收录了不少广告域（在广告
    配置里被 REJECT 掉、在 sr_cnip / sr_top500_banlist 等无广告配置里仍走 PROXY）；
    实测若把 REJECT 也计入会误报 119 条。这里只查被 DIRECT/其他策略抢先的情况
    （历史上白名单模板把 top500_direct/GEOIP 排在 manual_proxy 之前即此类）。
    """
    exact: dict[str, tuple[int, str]] = {}
    suffix: dict[str, tuple[int, str]] = {}
    keywords: list[tuple[int, str, str]] = []
    in_rule = False
    for idx, raw in enumerate(path.read_text(encoding='utf-8').splitlines()):
        s = raw.strip()
        if s.startswith('['):
            in_rule = s == '[Rule]'
            continue
        if not in_rule or not s or s.startswith('#'):
            continue
        parts = [p.strip() for p in s.split(',')]
        if len(parts) < 3 or parts[0].upper() == 'RULE-SET':
            continue
        kind, value, policy = parts[0].upper(), parts[1].lower(), parts[2].upper()
        if policy == 'REJECT':
            continue
        entry = (idx, f'{kind},{value},{policy}')
        if kind == 'DOMAIN':
            exact.setdefault(value, entry)
        elif kind == 'DOMAIN-SUFFIX':
            suffix.setdefault(value, entry)
        elif kind == 'DOMAIN-KEYWORD':
            keywords.append((idx, value, entry[1]))

    issues: list[str] = []
    for host in hosts:
        candidates: list[tuple[int, str]] = []
        if host in exact:
            candidates.append(exact[host])
        labels = host.split('.')
        for i in range(len(labels)):
            hit = suffix.get('.'.join(labels[i:]))
            if hit:
                candidates.append(hit)
        candidates.extend((idx, rule) for idx, kw, rule in keywords if kw in host)
        if not candidates:
            continue
        _, first = min(candidates)
        if not first.endswith(',PROXY'):
            issues.append(f'{path.name}: manual_proxy {host} 被 {first} 抢先匹配')
    return issues


def _confs_with_ad_rule_set() -> set[str]:
    return {
        path.stem
        for path in (FACTORY_ROOT / 'template').glob('sr_*.txt')
        if '{{ad}}' in path.read_text(encoding='utf-8')
    }


def _issues_from_rule_set_shadowed_direct(
    conf_names: list[str], hosts: list[str]
) -> list[str]:
    """manual_direct 是否被远程 ad.rule-set（REJECT，排在 manual_direct 之前）抢先屏蔽。"""
    if not conf_names:
        return []
    suffix_domains, exact_hosts, wildcards = load_rule_set_coverage()
    label = ', '.join(conf_names)
    return [
        f'{label}: manual_direct {host} 被 ad.rule-set REJECT 抢先屏蔽'
        for host in hosts
        if dns_outputs_covers(host, suffix_domains, exact_hosts, wildcards)
    ]


def _issues_from_ad_ignore() -> list[str]:
    """白名单里的域名不应再出现在广告产物中。

    ad_ignore.list 是「已知误伤」的排除表。若某个域名写进了白名单却仍被
    ad.rule-set / Host 通配命中，说明排除逻辑失效或上游换了写法，必须报出来，
    否则又会变成一次「某个 App 用不了」。
    """
    path = RESULTANT_DIR / 'ad_ignore.list'
    if not path.is_file():
        return []
    from ad import _is_ignored
    from build_util import read_entries

    entries = [e for e in read_entries(path) if e]
    if not entries:
        return []
    allow = set(entries)

    hits: list[str] = []
    rule_set = RESULTANT_DIR / 'ad.rule-set'
    if rule_set.is_file():
        for raw in rule_set.read_text(encoding='utf-8').splitlines():
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            parts = [p.strip() for p in line.split(',')]
            if len(parts) < 2:
                continue
            value = parts[1].lower().lstrip('*.')
            if _is_ignored(value, allow):
                hits.append(f'ad.rule-set 仍拦白名单域名: {line[:80]}')

    host_set = RESULTANT_DIR / 'ad_host_wildcard.set'
    if host_set.is_file():
        for raw in host_set.read_text(encoding='utf-8').splitlines():
            line = raw.strip()
            if not line or line.startswith('#'):
                continue
            value = line.split('=', 1)[0].strip().lower().lstrip('*.')
            if _is_ignored(value, allow):
                hits.append(f'ad_host_wildcard 仍拦白名单域名: {line[:80]}')

    return hits


def _issues_from_head_template() -> list[str]:
    path = FACTORY_ROOT / 'template' / 'sr_head.txt'
    text = path.read_text(encoding='utf-8')
    required = (
        'always-reject-url-rewrite = true',
        'udp-policy-not-supported-behaviour = REJECT',
        'bypass-system = true',
    )
    return [f'sr_head.txt: 缺少 {item}' for item in required if item not in text]


def audit(*, max_log: int = 15) -> dict:
    issues: list[str] = []
    # 少生成一份 conf 时，release.yml 的 `*.conf` glob 只会拷到现存文件，
    # 既不会报错，订阅端还会继续留着上一版同名文件——必须显式核对数量。
    absent = [name for name in CONFS_NAMES if not (REPO_ROOT / f'{name}.conf').is_file()]
    if absent:
        issues.append(f'缺少 conf 文件: {", ".join(absent)}')
    issues.extend(_issues_from_head_template())
    issues.extend(_issues_from_rule_set(RESULTANT_DIR / 'ad.rule-set'))
    gfw_rs = RESULTANT_DIR / 'gfw.rule-set'
    if not gfw_rs.is_file() or gfw_rs.stat().st_size == 0:
        issues.append('gfw.rule-set: 文件不存在或为空')
    else:
        gfw_rules = [
            l.strip()
            for l in gfw_rs.read_text(encoding='utf-8').splitlines()
            if l.strip() and not l.strip().startswith('#')
        ]
        bad_kind = [
            r for r in gfw_rules
            if not r.startswith(('DOMAIN-SUFFIX,', 'DOMAIN,', 'DOMAIN-KEYWORD,', 'IP-CIDR,', 'IP-CIDR6,'))
        ]
        if bad_kind:
            issues.append(f'gfw.rule-set: 非预期规则类型: {bad_kind[0][:80]}')
        bad_policy = [r for r in gfw_rules if not r.endswith(',PROXY')]
        if bad_policy:
            issues.append(f'gfw.rule-set: 策略应为 PROXY: {bad_policy[0][:80]}')
    for name in AD_CONF_NAMES:
        conf = REPO_ROOT / f'{name}.conf'
        if conf.is_file():
            issues.extend(_issues_from_conf(conf))
    direct_hosts = _manual_direct_hosts()
    for name in _confs_with_manual_direct():
        conf = REPO_ROOT / f'{name}.conf'
        if conf.is_file():
            issues.extend(_issues_from_shadowed_direct(conf, direct_hosts))
    proxy_hosts = _manual_proxy_hosts()
    for name in _confs_with_manual_proxy():
        conf = REPO_ROOT / f'{name}.conf'
        if conf.is_file():
            issues.extend(_issues_from_shadowed_proxy(conf, proxy_hosts))
    issues.extend(
        _issues_from_rule_set_shadowed_direct(
            sorted(
                set(_confs_with_manual_direct()) & _confs_with_ad_rule_set()
            ),
            direct_hosts,
        )
    )
    issues.extend(_issues_from_modules())
    issues.extend(_issues_from_ad_ignore())

    result = {
        'issue_count': len(issues),
        'issues': issues[:max_log],
    }
    if issues:
        log(f'audit_sr: {len(issues)} compliance issue(s)')
        for item in issues[:max_log]:
            log(f'  - {item}')
        if len(issues) > max_log:
            log(f'  ... and {len(issues) - max_log} more')
    else:
        log('audit_sr: ok (RULE-SET/pre-matching/MITM %APPEND%/General 参数/manual_direct 优先级)')
    return result


def main() -> int:
    return 1 if audit()['issue_count'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
