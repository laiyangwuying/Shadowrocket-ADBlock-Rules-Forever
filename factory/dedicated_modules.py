# -*- coding: utf-8 -*-
"""扫描 module/ 专用模块，供 AdBlock 构建时剔除重复策略与域名。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

ADBLOCK_MODULE_NAME = 'AdBlock.module'
_SECTION_RE = re.compile(
    r'^\[(URL Rewrite|MITM|Script|Rule|Map Local|Body Rewrite|Header Rewrite)\]\s*$',
    re.I,
)
_HOSTNAME_RE = re.compile(r'^hostname\s*=', re.I)

# 仅这些会与 AdBlock 双开冲突：构建时从 AdBlock 剔除其域名/Rewrite。
# appAdBlock / adultraplus / wechatAdBlock 是增强合集，不参与剔除——否则 AdBlock
# 的 App MITM（模板约 150 主机）会被掏空，只开 AdBlock 时 HTTPS 去广告大幅失效。
EXCLUSIVE_DEDICATED_MODULES = frozenset({
    'YouTubeNoAd.sgmodule',
    'DiDiClean.sgmodule',
    'RedBook.srmodule',
})

# YouTube/googlevideo 由 YouTubeNoAd.sgmodule 负责，构建 AdBlock 时始终剔除
CORE_VIDEO_SUFFIXES = frozenset({
    'googlevideo.com',
    'youtube.com',
    'youtubei.googleapis.com',
    'youtube.googleapis.com',
    'youtube-nocookie.com',
    'youtubekids.com',
    'ytimg.com',
    'ggpht.com',
    'gvt1.com',
})
# 典型 googlevideo CDN 探测 URL（含 rr*---sn-* 子域）
CORE_GOOGLEVIDEO_PROBE_URLS = (
    'https://rr4---sn-a5meknzk.googlevideo.com/initplayback?source=youtube&oad=1',
    'https://rr4---sn-a5meknzk.googlevideo.com/videoplayback?expire=1',
    'https://rr5---sn-a5meknsy.googlevideo.com/initplayback?source=youtube&oad=1',
    'https://redirector.googlevideo.com/videoplayback?expire=1',
)


def _clean_text_newlines(text: str) -> str:
    return text.replace('\r\n', '\n').replace('\r', '')


def _normalize_rewrite_for_match(line: str) -> str:
    return line.replace(r'\.', '.').replace(r'\/', '/').lower()


_REJECT_ACTION_RE = re.compile(r'\s+-?\s*reject(-[\w.]+)?$', re.I)


def _rewrite_pattern_only(line: str) -> str:
    """剥掉行尾动作词，只留 URL 模式。

    SR 动作有 reject / reject-200 / reject-0 / reject-dict / reject-img，写法
    既可能是 `x reject` 也可能是 `x - reject`。原先按固定元组逐个 endswith，
    ' reject' 先命中会把 ` - reject` 剥成尾部残留 ' -'，reject-dict / reject-img
    干脆不剥，导致 pattern 索引两边对不上、专用模块去重形同虚设。
    """
    pat = line.strip()
    stripped = _REJECT_ACTION_RE.sub('', pat)
    if stripped != pat:
        return stripped.strip()
    if ' $' in pat:
        return pat.split(' $', 1)[0].strip()
    if ' _ ' in pat:
        return pat.split(' _ ', 1)[0].strip()
    return pat


def _parse_mitm_hostname_value(line: str) -> str:
    raw = line.strip()
    if '=' in raw:
        raw = raw.split('=', 1)[1].strip()
    if raw.upper().startswith('%APPEND%'):
        raw = raw[8:].strip()
    return raw

def _pattern_from_extended_line(line: str) -> str:
    """Map Local / Body Rewrite / Header Rewrite 行首 URL 模式。"""
    stripped = line.strip()
    if not stripped or stripped.startswith('#'):
        return ''
    if stripped.lower().startswith('http-response-jq '):
        return stripped.split(None, 2)[1] if len(stripped.split(None, 2)) >= 2 else ''
    if stripped.lower().startswith('http-response '):
        return stripped.split(None, 2)[1] if len(stripped.split(None, 2)) >= 2 else ''
    if ' data-type=' in stripped:
        return stripped.split(' data-type=', 1)[0].strip()
    return _rewrite_pattern_only(stripped)


_RULE_DOMAIN_RE = re.compile(r'DOMAIN(?:-SUFFIX)?,([^,\)]+)', re.I)
_SCRIPT_PATTERN_RE = re.compile(r'pattern\s*=\s*([^,\s]+)', re.I)
_DOMAIN_LIKE_RE = re.compile(
    r'([a-z0-9][-a-z0-9]*(?:\.[a-z0-9][-a-z0-9]*){1,})',
    re.I,
)


_MODULE_SUFFIXES = frozenset({'.module', '.sgmodule', '.srmodule'})

def _normalize_pattern_key(line: str) -> str:
    return _rewrite_pattern_only(line).strip().lower()


def _extract_domains_from_text(text: str) -> set[str]:
    normalized = _normalize_rewrite_for_match(text)
    found: set[str] = set()
    for match in _DOMAIN_LIKE_RE.finditer(normalized):
        domain = match.group(1).lower().rstrip('.')
        if '.' not in domain or len(domain) < 4:
            continue
        if domain.replace('.', '').isdigit():
            continue
        found.add(domain)
    return found


def _core_video_host(host: str) -> bool:
    h = host.lower().strip().rstrip('.')
    if not h:
        return False
    if ':' in h and h.count(':') == 1:
        h = h.split(':', 1)[0]
    if 'googlevideo' in h:
        return True
    for suffix in CORE_VIDEO_SUFFIXES:
        if h == suffix or h.endswith('.' + suffix):
            return True
    return False


def _core_video_domain(domain: str) -> bool:
    d = domain.lower().strip().rstrip('.')
    if not d:
        return False
    if 'googlevideo' in d:
        return True
    if '.youtube.' in f'.{d}.':
        return True
    for suffix in CORE_VIDEO_SUFFIXES:
        if d == suffix or d.endswith('.' + suffix):
            return True
    return False


def _matches_core_googlevideo_probe(line: str) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith('#'):
        return False
    pat = _rewrite_pattern_only(stripped)
    for url in CORE_GOOGLEVIDEO_PROBE_URLS:
        try:
            if re.search(pat, url, re.I):
                return True
        except re.error:
            return False
    return False


def _host_matches_token(host: str, token: str) -> bool:
    host = host.lower().strip().rstrip('.')
    if ':' in host and host.count(':') == 1:
        host = host.split(':', 1)[0]

    token = token.strip().lower()
    if not token:
        return False
    if token.startswith('-'):
        token = token[1:]
    if ':' in token and token.count(':') == 1:
        token = token.split(':', 1)[0]

    if '*' not in token and '?' not in token:
        return host == token or host.endswith('.' + token)

    if token.startswith('*.'):
        suffix = token[2:].rstrip('.*')
        return host == suffix or host.endswith('.' + suffix)

    if token.endswith('.*'):
        prefix = token[:-2]
        return host.startswith(prefix) or f'.{prefix}.' in f'.{host}.'

    regex = '^' + re.escape(token).replace(r'\*', '.*').replace(r'\?', '.') + '$'
    try:
        return bool(re.match(regex, host))
    except re.error:
        return False


@dataclass
class DedicatedModuleIndex:
    """module/ 内除 AdBlock 外专用模块的策略索引。"""

    sources: tuple[str, ...] = ()
    rewrite_patterns: frozenset[str] = field(default_factory=frozenset)
    host_tokens: tuple[str, ...] = ()
    host_suffixes: frozenset[str] = field(default_factory=frozenset)
    host_literals: frozenset[str] = field(default_factory=frozenset)
    domain_markers: frozenset[str] = field(default_factory=frozenset)
    probe_urls: tuple[str, ...] = ()

    def is_protected_host(self, host: str) -> bool:
        h = host.lower().strip().rstrip('.')
        if not h:
            return False
        if ':' in h and h.count(':') == 1:
            h = h.split(':', 1)[0]

        if _core_video_host(h):
            return True

        if h in self.host_literals:
            return True
        for suffix in self.host_suffixes:
            if h == suffix or h.endswith('.' + suffix):
                return True
        for token in self.host_tokens:
            if _host_matches_token(h, token):
                return True
        return self._domain_marker_covers(h)

    def _domain_marker_covers(self, domain: str) -> bool:
        domain = domain.lower()
        if domain in self.domain_markers:
            return True
        for suffix in self.host_suffixes:
            if domain == suffix or domain.endswith('.' + suffix):
                return True
        return False

    def is_dedicated_rewrite(self, line: str) -> bool:
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            return False

        if _matches_core_googlevideo_probe(stripped):
            return True

        normalized = _normalize_rewrite_for_match(stripped)
        if 'googlevideo' in normalized:
            return True

        pattern_key = _normalize_pattern_key(stripped)
        if pattern_key in self.rewrite_patterns:
            return True

        domains = _extract_domains_from_text(stripped)
        if domains:
            if any(
                _core_video_domain(domain)
                or self._domain_marker_covers(domain)
                or self.is_protected_host(domain)
                for domain in domains
            ):
                return True

        pat = _rewrite_pattern_only(stripped)
        for url in self.probe_urls:
            try:
                if re.search(pat, url, re.I):
                    return True
            except re.error:
                return False
        return False

    def is_dedicated_abp_rule(self, line: str) -> bool:
        lowered = line.lower().strip()
        if not lowered or lowered.startswith('!') or lowered.startswith('@@'):
            return False

        if 'googlevideo' in lowered:
            return True
        for suffix in CORE_VIDEO_SUFFIXES:
            if suffix in lowered:
                return True

        if lowered.startswith('||'):
            host_part = lowered[2:].split('^', 1)[0].split('/', 1)[0].split('$', 1)[0]
            host_part = host_part.split(':', 1)[0]
            if self.is_protected_host(host_part) or self._domain_marker_covers(host_part):
                return True

        for marker in self.domain_markers:
            if '.' not in marker:
                continue
            if marker in lowered:
                host_part = lowered[2:].split('^', 1)[0].split('/', 1)[0].split('$', 1)[0]
                if marker in host_part or host_part.endswith('.' + marker):
                    return True
        return False

    def comment_mentions_dedicated_domain(self, comment: str) -> bool:
        lowered = _normalize_rewrite_for_match(comment)
        if 'googlevideo' in lowered:
            return True
        for suffix in self.host_suffixes:
            if suffix in lowered:
                return True
        for marker in self.domain_markers:
            if '.' in marker and marker in lowered:
                return True
        return False


def _ingest_host_token(
    token: str,
    host_tokens: list[str],
    host_suffixes: set[str],
    host_literals: set[str],
    domain_markers: set[str],
) -> None:
    raw = token.strip()
    if not raw:
        return
    # '-' 开头是 MITM 排除项（银行/支付域名不解密），不是"本模块负责拦截"的域名。
    # 原先 lstrip('-') 后按正域名入库，使排除项变成受保护域名，AdBlock 里这些
    # 域名的广告规则会被误判为"专用模块已覆盖"而删除。
    if raw.startswith('-'):
        return
    host_tokens.append(raw)
    t = raw.lower()
    if ':' in t and t.count(':') == 1:
        t = t.split(':', 1)[0]

    if t.startswith('*.'):
        suffix = t[2:].rstrip('.*')
        if suffix:
            host_suffixes.add(suffix)
            domain_markers.add(suffix)
        return

    if '*' in t or '?' in t:
        core = re.sub(r'[*?]+', ' ', t).strip()
        for part in core.split():
            if '.' in part:
                domain_markers.add(part.strip('.'))
        return

    host_literals.add(t)
    domain_markers.add(t)


def _build_probe_urls(
    host_suffixes: set[str],
    host_literals: set[str],
) -> list[str]:
    probes: list[str] = []
    for suffix in sorted(host_suffixes):
        probes.append(f'https://test.{suffix}/')
        if suffix.endswith('googlevideo.com'):
            probes.append(
                f'https://rr5---sn-test.{suffix}/initplayback?source=youtube&oad=1'
            )
    for host in sorted(host_literals)[:300]:
        probes.append(f'https://{host}/')
    return probes


def _parse_module_file(path: Path) -> tuple[str, dict[str, list[str]]]:
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for raw in _clean_text_newlines(path.read_text(encoding='utf-8', errors='replace')).splitlines():
        line = raw.strip()
        if not line or line.startswith('#!'):
            continue
        section_match = _SECTION_RE.match(line)
        if section_match:
            current = section_match.group(1).lower()
            sections.setdefault(current, [])
            continue
        if current:
            sections[current].append(line)
    name = path.name
    for raw in _clean_text_newlines(path.read_text(encoding='utf-8', errors='replace')).splitlines():
        if raw.startswith('#!name'):
            name = raw.split('=', 1)[-1].strip() or path.name
            break
    return name, sections


def build_dedicated_module_index(module_dir: Path) -> DedicatedModuleIndex:
    rewrite_patterns: set[str] = set()
    host_tokens: list[str] = []
    host_suffixes: set[str] = set()
    host_literals: set[str] = set()
    domain_markers: set[str] = set()
    sources: list[str] = []

    for path in sorted(module_dir.iterdir()):
        if path.name == ADBLOCK_MODULE_NAME:
            continue
        if path.suffix not in _MODULE_SUFFIXES:
            continue
        if not path.is_file():
            continue
        # 合集类模块不参与 AdBlock 剔除，避免 MITM/静态 Rewrite 被掏空
        if path.name not in EXCLUSIVE_DEDICATED_MODULES:
            continue

        mod_name, sections = _parse_module_file(path)
        sources.append(f'{path.name}({mod_name})')

        for section in ('url rewrite', 'map local', 'body rewrite', 'header rewrite'):
            for line in sections.get(section, []):
                if line.startswith('#'):
                    continue
                pat_line = line if section == 'url rewrite' else _pattern_from_extended_line(line)
                if not pat_line:
                    continue
                rewrite_patterns.add(_normalize_pattern_key(pat_line))
                domain_markers.update(_extract_domains_from_text(pat_line))

        for line in sections.get('mitm', []):
            if not line.lower().startswith('hostname'):
                continue
            hosts = _parse_mitm_hostname_value(line)
            for token in hosts.split(','):
                _ingest_host_token(token, host_tokens, host_suffixes, host_literals, domain_markers)

        for line in sections.get('script', []):
            match = _SCRIPT_PATTERN_RE.search(line)
            if not match:
                continue
            pattern = match.group(1)
            domain_markers.update(_extract_domains_from_text(pattern))
            for domain in _extract_domains_from_text(pattern):
                host_literals.add(domain)

        for line in sections.get('rule', []):
            for match in _RULE_DOMAIN_RE.finditer(line):
                token = match.group(1).strip()
                _ingest_host_token(token, host_tokens, host_suffixes, host_literals, domain_markers)

    host_suffixes.update(CORE_VIDEO_SUFFIXES)
    domain_markers.update(CORE_VIDEO_SUFFIXES)
    probe_urls = list(CORE_GOOGLEVIDEO_PROBE_URLS) + _build_probe_urls(host_suffixes, host_literals)
    return DedicatedModuleIndex(
        sources=tuple(sources),
        rewrite_patterns=frozenset(rewrite_patterns),
        host_tokens=tuple(host_tokens),
        host_suffixes=frozenset(host_suffixes),
        host_literals=frozenset(host_literals),
        domain_markers=frozenset(domain_markers),
        probe_urls=tuple(probe_urls),
    )


@lru_cache(maxsize=4)
def get_dedicated_module_index(module_dir: str) -> DedicatedModuleIndex:
    return build_dedicated_module_index(Path(module_dir))


def default_module_index() -> DedicatedModuleIndex:
    module_dir = Path(__file__).resolve().parent.parent / 'module'
    return get_dedicated_module_index(str(module_dir))
