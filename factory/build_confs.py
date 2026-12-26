# -*- coding: utf-8 -*-

from __future__ import annotations

import re
import time
from functools import lru_cache
from pathlib import Path

from ad import dns_outputs_covers, load_rule_set_coverage
from build_util import FACTORY_ROOT, RESULTANT_DIR, atomic_write, log, read_entries
from idna_util import drain_corrections, is_ip_host, normalize_hostname, write_corrections_log
from publish_urls import AD_RULE_SET_URL, GFW_RULE_SET_URL, RELEASE_RAW_BASE
from sr_policy import REJECT_EXTS, normalize_policy, policy_suffix

REPO_ROOT = FACTORY_ROOT.parent
TEMPLATE_DIR = FACTORY_ROOT / 'template'

CONFS_NAMES = [
    'sr_top500_banlist_ad',
    'sr_top500_banlist',
    'sr_top500_whitelist_ad',
    'sr_top500_whitelist',
    'sr_adb',
    'sr_direct_banad',
    'sr_proxy_banad',
    'sr_cnip', 'sr_cnip_ad',
    'sr_backcn', 'sr_backcn_ad',
    'sr_ad_only',
]

# 走代理为主的分流策略：启用 APNS 直连优化。
# 代理 UDP/QUIC 由 [General] 的 udp-policy-not-supported-behaviour 与 block-quic 控制，
# 不用 AND,((FINAL,PROXY),(PROTOCOL,UDP))：手册里 FINAL 只是兜底策略、不是可匹配子条件。
PROXY_ORIENTED_CONFS = frozenset({
    'sr_top500_banlist_ad',
    'sr_top500_banlist',
    'sr_top500_whitelist_ad',
    'sr_top500_whitelist',
    'sr_adb',
    'sr_proxy_banad',
    'sr_cnip',
    'sr_cnip_ad',
})

# 含去广告 MITM / URL Rewrite 尾部（sr_foot_ad.txt）
AD_FOOT_CONFS = frozenset(
    n for n in CONFS_NAMES if n.endswith('_ad') or n in ('sr_adb', 'sr_proxy_banad', 'sr_direct_banad')
)

# 方案 A：仅 FINAL 非全代理的配置需要按域名 UDP 降级（其余由 FINAL,PROXY+UDP 兜底）
STREAMING_UDP_CONFS = frozenset({
    'sr_direct_banad',
    'sr_backcn_ad',
    'sr_adb',
})

@lru_cache(maxsize=16)
def _tpl(name: str) -> str:
    return (TEMPLATE_DIR / name).read_text(encoding='utf-8')


def _general_section() -> str:
    """从主模板截出 [General] 段（含 update-url 与 always-reject-url-rewrite）。"""
    head = _tpl('sr_head.txt')
    return head[: head.index('[Host]')]


def _assemble_prefix(conf_name: str) -> str:
    if conf_name == 'sr_ad_only':
        # sr_ad_only 的模板只有 [Host]/[Rule]，但 [Rule]/[URL Rewrite]/[MITM]
        # 都依赖 [General] 里的 always-reject-url-rewrite 与 update-url，
        # 缺了会自动更新失效、REJECT 在非全局路由模式下也不生效。
        return _general_section() + _tpl('sr_head_ad_only.txt').replace(
            '{{ad_host}}', _ad_host_string()
        )
    parts = [_tpl('sr_head.txt')]
    if conf_name in AD_FOOT_CONFS:
        parts[0] = parts[0].replace('{{ad_host}}', _ad_host_string())
    else:
        parts[0] = parts[0].replace('{{ad_host}}', '')
    if conf_name in STREAMING_UDP_CONFS:
        parts.append(_tpl('sr_head_rules_streaming.txt'))
    if conf_name in PROXY_ORIENTED_CONFS:
        parts.append(_tpl('sr_head_rules_apns.txt'))
    return ''.join(parts)


def _assemble_suffix(conf_name: str) -> str:
    if conf_name in AD_FOOT_CONFS:
        return _tpl('sr_foot_ad.txt')
    return _tpl('sr_foot_basic.txt')


def _ad_host_string() -> str:
    path = RESULTANT_DIR / 'ad_host_wildcard.set'
    if not path.is_file():
        return ''
    lines: list[str] = []
    for raw in path.read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        lines.append(line + '\n')
    if not lines:
        return ''
    return '# Cats-Team dns.txt → Host 级拦截（等效 DNS 过滤）\n' + ''.join(lines)


def _ad_rules_string() -> str:
    lines = [
        '# Cats-Team AdRules dns.txt → RULE-SET(DOMAIN-SUFFIX) + 正则关键词\n',
        f'RULE-SET,{AD_RULE_SET_URL},REJECT{REJECT_EXTS}\n',
    ]
    for kw in read_entries(RESULTANT_DIR / 'ad_keyword.list'):
        lines.append(f'DOMAIN-KEYWORD,{kw},REJECT{REJECT_EXTS}\n')
    return ''.join(lines)


def _rule_line_from_plain_entry(content: str, kind: str) -> str | None:
    if not content:
        return None

    policy = normalize_policy(kind)
    extras = policy_suffix(kind)

    if content.startswith('KEYWORD:'):
        keyword = content[8:].strip().lower()
        if not keyword:
            return None
        return f'DOMAIN-KEYWORD,{keyword},{policy}{extras}\n'

    prefix = 'DOMAIN-SUFFIX'
    if content.startswith('FULL:'):
        prefix = 'DOMAIN'
        content = content[5:].strip()
    if not content:
        return None

    if not is_ip_host(content) and ('.' in content or not content.isascii()):
        normalized = normalize_hostname(content, source='build_confs')
        if normalized is None:
            return None
        content = normalized

    if is_ip_host(content):
        prefix = 'IP-CIDR'
        host = content.split('/')[0]
        if ':' in host:
            if '/' not in content:
                content += '/128'
        elif '/' not in content:
            content += '/32'
    else:
        # 无点条目（如 apple、google）是顶级域，按后缀匹配；写成关键词会吞掉 apple.com 等直连域名
        content = content.lower()

    # Shadowrocket 只认 IP-CIDR（同时匹配 IPv4/IPv6）；IP-CIDR6 不在其规则类型表中，
    # 实测会因识别不出而被丢弃，故这里不再生成。
    return f'{prefix},{content},{policy}{extras}\n'


def _rules_string_from_file(path: str | Path, kind: str) -> str:
    lines_out: list[str] = []
    for raw in Path(path).read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            lines_out.append(line + '\n')
            continue
        rule = _rule_line_from_plain_entry(line, kind)
        if rule:
            lines_out.append(rule)
    return ''.join(lines_out)


def _manual_direct_rules_string() -> str:
    """手工直连 + 构建时生成的 Apple 国家域 / 国内子域直连。"""
    parts = [_rules_string_from_file(FACTORY_ROOT / 'manual_direct.txt', 'Direct')]
    auto_path = RESULTANT_DIR / 'auto_direct.list'
    if auto_path.is_file():
        parts.append('# auto direct: Apple country domains and China children under proxy parents\n')
        parts.append(_rules_string_from_file(auto_path, 'Direct'))
    return ''.join(parts)


def _merged_gfw_rules_string(kind: str) -> str:
    ret: list[str] = []
    full_hosts: set[str] = set()
    suffix_raw: set[str] = set()

    for rel in ('resultant/gfw.list', 'manual_gfwlist.txt'):
        path = FACTORY_ROOT / rel
        for raw in path.read_text(encoding='utf-8').splitlines():
            line = raw.strip()
            if not line:
                continue
            if line.startswith('#'):
                ret.append(line + '\n')
                continue
            if line.startswith('FULL:'):
                h = line[5:].strip()
                if h:
                    full_hosts.add(h)
            else:
                suffix_raw.add(line)

    for h in sorted(full_hosts):
        rule = _rule_line_from_plain_entry('FULL:' + h, kind)
        if rule:
            ret.append(rule)
    for line in sorted(suffix_raw):
        rule = _rule_line_from_plain_entry(line, kind)
        if rule:
            ret.append(rule)
    return ''.join(ret)


def _write_gfw_rule_set() -> int:
    """把 gfw.list + manual_gfwlist 写成远程 rule-set（PROXY），供 conf 的 RULE-SET 引用。

    banlist 系列原来把 2.6 万行 PROXY 规则内联进 conf（1MB 文本），改为远程
    规则集后 conf 只剩一行引用：与 ad.rule-set 同一模式，订阅体积/编译开销都降下来。
    """
    content = _merged_gfw_rules_string('Proxy')
    atomic_write(RESULTANT_DIR / 'gfw.rule-set', content)
    return sum(
        1
        for l in content.splitlines()
        if l.strip() and not l.strip().startswith('#')
    )


def _manual_reject_rules_string() -> tuple[str, int]:
    suffix_domains, exact_hosts, wildcards = load_rule_set_coverage()
    lines_out: list[str] = []
    skipped = 0
    for raw in (FACTORY_ROOT / 'manual_reject.txt').read_text(encoding='utf-8').splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith('#'):
            lines_out.append(line + '\n')
            continue
        content = line
        is_full = content.startswith('FULL:')
        if is_full:
            content = content[5:].strip()
        if content and not is_ip_host(content) and ('.' in content or not content.isascii()):
            normalized = normalize_hostname(content, source='manual_reject')
            # 判定覆盖要用与将要生成的规则同等的强度：非 FULL 条目会生成
            # DOMAIN-SUFFIX，而 ad.rule-set 里只有 DOMAIN,<host>（仅精确匹配）
            # 时并不覆盖其子域，若按"已覆盖"跳过就会丢掉整片子域拦截。
            covered = dns_outputs_covers(
                normalized,
                suffix_domains,
                exact_hosts if is_full else set(),
                wildcards,
            )
            if normalized is not None and covered:
                skipped += 1
                continue
        rule = _rule_line_from_plain_entry(line, 'Reject')
        if rule:
            lines_out.append(rule)
    return ''.join(lines_out), skipped


def _dedupe_rule_lines(text: str) -> str:
    """[Rule] 段内按行去重，保留首次出现的顺序。

    top500_proxy 与 gfwlist 会对同一域名给出同一条 PROXY 规则，实测
    sr_top500_banlist.conf 里有 326 条完全重复。首条命中语义下重复无害，
    但会撑大文件、虚高「策略」计数，也让 diff 噪声变大。
    注释与空行不参与去重（同一句注释可能有意出现多次）。
    """
    out: list[str] = []
    seen: set[str] = set()
    in_rule = False
    for raw in text.splitlines(keepends=True):
        s = raw.strip()
        if s.startswith('['):
            in_rule = s == '[Rule]'
            seen = set()
            out.append(raw)
            continue
        if in_rule and s and not s.startswith('#'):
            if raw in seen:
                continue
            seen.add(raw)
        out.append(raw)
    return ''.join(out)


def _count_rule_lines(text: str) -> int:
    in_rule = False
    n = 0
    for raw in text.splitlines():
        s = raw.strip()
        if s.startswith('['):
            in_rule = s == '[Rule]'
            continue
        if in_rule and s and not s.startswith('#'):
            n += 1
    return n


def build() -> dict:
    manual_reject, manual_reject_skipped = _manual_reject_rules_string()
    gfw_rule_set_lines = _write_gfw_rule_set()
    ad_rule_set_count = len(read_entries(RESULTANT_DIR / 'ad.rule-set'))
    # 头部 gfw= 展示实际发布的 gfw 规则集条数（含 manual_gfwlist 增补），
    # 与旧版内联时的「gfw 规则行数」口径一致。
    gfw_count = gfw_rule_set_lines
    values = {
        'build_time': time.strftime('%Y-%m-%d %H:%M:%S'),
        'ad_rule_set_count': str(ad_rule_set_count),
        'gfw_count': str(gfw_count),
        'conf_rule_count': '0',
        'top500_proxy': _rules_string_from_file(RESULTANT_DIR / 'top500_proxy.list', 'Proxy'),
        'top500_direct': _rules_string_from_file(RESULTANT_DIR / 'top500_direct.list', 'Direct'),
        'ad': _ad_rules_string(),
        'manual_direct': _manual_direct_rules_string(),
        'manual_proxy': _rules_string_from_file(FACTORY_ROOT / 'manual_proxy.txt', 'Proxy'),
        'manual_reject': manual_reject,
        'gfwlist': f'# gfw 列表改由远程规则集提供（含 manual_gfwlist）\nRULE-SET,{GFW_RULE_SET_URL},PROXY\n',
    }

    written: list[str] = []
    for conf_name in CONFS_NAMES:
        values['release_update_url'] = RELEASE_RAW_BASE + conf_name + '.conf'
        body = (TEMPLATE_DIR / f'{conf_name}.txt').read_text(encoding='utf-8')
        template = _assemble_prefix(conf_name) + body + _assemble_suffix(conf_name)

        # 先填除 conf_rule_count 外的占位，再统计 [Rule] 行数回填
        values['conf_rule_count'] = '0'
        for mark in set(re.findall(r'{{(.+?)}}', template)):
            if mark in values:
                template = template.replace('{{' + mark + '}}', values[mark])
        template = _dedupe_rule_lines(template)
        values['conf_rule_count'] = str(_count_rule_lines(template))
        template = re.sub(
            r'(# build .+ \| conf≈)\d+',
            r'\g<1>' + values['conf_rule_count'],
            template,
            count=1,
        )

        atomic_write(REPO_ROOT / f'{conf_name}.conf', template)
        written.append(conf_name)

    write_corrections_log(
        str(RESULTANT_DIR / 'idna_corrections.log'),
        drain_corrections(),
        append=True,
    )

    summary = (
        f'# build time: {values["build_time"]}\n'
        f'confs: {len(written)}\n'
        f'ad rule-set lines: {len(read_entries(RESULTANT_DIR / "ad.rule-set"))}\n'
        f'ad entries (suffix): {len(load_rule_set_coverage()[0])}\n'
        f'manual_reject skipped (in rule-set): {manual_reject_skipped}\n'
        f'cats-team rewrite: {len(read_entries(RESULTANT_DIR / "cats_team_rewrite.list"))}\n'
        f'gfw entries: {len(read_entries(RESULTANT_DIR / "gfw.list"))}\n'
        f'gfw rule-set lines: {gfw_rule_set_lines}\n'
        f'rule_set_url: {AD_RULE_SET_URL}\n'
    )
    atomic_write(RESULTANT_DIR / 'build_summary.txt', summary)

    log(f'build_confs: wrote {len(written)} conf files')
    return {
        'confs': len(written),
        'manual_reject_skipped': manual_reject_skipped,
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
