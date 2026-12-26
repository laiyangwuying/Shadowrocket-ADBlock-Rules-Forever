# -*- coding: utf-8 -*-
"""镜像 module 中 script-path 引用的远端脚本，并重写为仓库 raw 地址。"""

from __future__ import annotations

import hashlib
import json
import re
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import unquote, urlparse

from build_util import (
    FACTORY_ROOT,
    RESULTANT_DIR,
    atomic_write,
    fetch_text,
    fetch_text_conditional,
    log,
)
from publish_urls import BUILD_RAW_BASE

REPO_ROOT = FACTORY_ROOT.parent
SCRIPTS_ROOT = REPO_ROOT / 'scripts'
MODULE_ROOT = REPO_ROOT / 'module'
VENDOR_ROOT = FACTORY_ROOT / 'vendor'

SCRIPT_PATH_RE = re.compile(r'(script-path=)(https?://[^,\s]+)', re.I)
MODULE_GLOBS = ('*.module', '*.sgmodule', '*.srmodule')

_GITHUB_BLOB_RE = re.compile(
    r'^https://github\.com/([^/]+)/([^/]+)/blob/([^/]+)/(.*)$', re.I
)
_GITHUB_RAW_RE = re.compile(
    r'^https://github\.com/([^/]+)/([^/]+)/raw/([^/]+)/(.*)$', re.I
)
_GH_REFS_HEADS_RE = re.compile(
    r'^https://raw\.githubusercontent\.com/([^/]+)/([^/]+)/refs/heads/([^/]+)/(.*)$',
    re.I,
)


def normalize_script_url(url: str) -> str:
    url = url.strip()
    m = _GITHUB_BLOB_RE.match(url)
    if m:
        return (
            f'https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/'
            f'{m.group(3)}/{m.group(4)}'
        )
    m = _GITHUB_RAW_RE.match(url)
    if m:
        return (
            f'https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/'
            f'{m.group(3)}/{m.group(4)}'
        )
    m = _GH_REFS_HEADS_RE.match(url)
    if m:
        return (
            f'https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/'
            f'{m.group(3)}/{m.group(4)}'
        )
    return url


_UNSAFE_SEGMENT_RE = re.compile(r'[^A-Za-z0-9._-]')


def _local_relpath(url: str) -> str:
    """镜像落盘路径，强制限制在 scripts/ 之下。

    script-path 取自第三方模块正文：unquote 之后 `..` 与 `%2F` 会拼出穿越路径，
    原先实测能写到仓库根（`sr_adb.<hash>.conf`）乃至仓库之外；而 main.yml 的
    `git add -A` 会把它连同 release.yml 一起发布到订阅端，等于对外暴露任意路径
    写入。这里丢弃空段/`.`/`..`，并过滤每段非法字符。
    """
    parsed = urlparse(url)
    host = _UNSAFE_SEGMENT_RE.sub('_', parsed.netloc) or 'host'
    parts = [
        _UNSAFE_SEGMENT_RE.sub('_', seg)
        for seg in unquote(parsed.path).split('/')
        if seg not in ('', '.', '..')
    ]
    if not parts:
        parts = ['index']
    digest = hashlib.sha1(url.encode('utf-8')).hexdigest()[:10]
    name = parts[-1]
    suffix = Path(name).suffix or '.js'
    stem = Path(name).stem or 'index'
    parent = '/'.join(parts[:-1])
    leaf = f'{stem}.{digest}{suffix}'
    rel = f'{host}/{parent}/{leaf}' if parent else f'{host}/{leaf}'
    return f'scripts/{rel}'


def _mirrored_url(rel_path: str) -> str:
    return BUILD_RAW_BASE + rel_path.replace('\\', '/')


def _is_mirrored_url(url: str) -> bool:
    prefix = BUILD_RAW_BASE + 'scripts/'
    return url.startswith(prefix)


def _scan_module_files() -> list[Path]:
    """仅扫描发布的 module/；vendor/ 为历史缓存，可能含失效外链。"""
    files: list[Path] = []
    if MODULE_ROOT.is_dir():
        for pattern in MODULE_GLOBS:
            files.extend(sorted(MODULE_ROOT.glob(pattern)))
    return files


def _count_local_scripts() -> int:
    if not SCRIPTS_ROOT.is_dir():
        return 0
    return sum(1 for p in SCRIPTS_ROOT.rglob('*') if p.is_file())


def _mirrored_ref_rel(url: str) -> str | None:
    """`BUILD_RAW_BASE + scripts/...` 形式的地址 → 本地相对路径 `scripts/...`。"""
    prefix = BUILD_RAW_BASE + 'scripts/'
    if url.startswith(prefix):
        return 'scripts/' + url[len(prefix):]
    return None


def _manifest_upstream_by_local() -> dict[str, str]:
    """manifest.tsv 的 local_path -> normalized（上游原始地址）。"""
    path = RESULTANT_DIR / 'script_mirror.manifest.tsv'
    if not path.is_file():
        return {}
    out: dict[str, str] = {}
    for raw in path.read_text(encoding='utf-8').splitlines():
        if not raw.strip() or raw.startswith('#'):
            continue
        parts = raw.split('\t')
        if len(parts) >= 4:
            out[parts[2]] = parts[1]
    return out


def _heal_missing_mirrors(files: list[Path], groups: dict[str, set[str]]) -> int:
    """模块指向镜像地址、但本地文件缺失时，按 manifest 找回上游地址重拉。

    _collect_script_urls 会跳过镜像地址，所以一旦脚本文件没进仓库（手工改写
    模块后漏提交 scripts/ 即如此），CI 永远不会补下载，script-path 就一直 404。
    """
    referenced: set[str] = set()
    for path in files:
        text = path.read_text(encoding='utf-8', errors='replace')
        for _prefix, url in SCRIPT_PATH_RE.findall(text):
            rel = _mirrored_ref_rel(url.strip())
            if rel and not (REPO_ROOT / rel).is_file():
                referenced.add(rel)
    if not referenced:
        return 0
    upstream = _manifest_upstream_by_local()
    healed = 0
    for rel in sorted(referenced):
        src = upstream.get(rel)
        if not src:
            log(f'vendor_scripts: 镜像文件缺失且 manifest 无记录 → {rel}')
            continue
        groups.setdefault(src, set()).add(src)
        healed += 1
    log(f'vendor_scripts: 发现 {healed} 个镜像文件缺失，已按 manifest 回溯重拉')
    return healed


def _collect_script_urls(files: list[Path]) -> dict[str, set[str]]:
    """original url -> set of normalized aliases"""
    groups: dict[str, set[str]] = {}
    for path in files:
        text = path.read_text(encoding='utf-8', errors='replace')
        for _prefix, url in SCRIPT_PATH_RE.findall(text):
            original = url.strip()
            if _is_mirrored_url(original):
                continue
            normalized = normalize_script_url(original)
            key = normalized
            groups.setdefault(key, set()).add(original)
            groups[key].add(normalized)
    return groups


DOWNLOAD_WORKERS = 8


_ETAG_STATE_NAME = 'script_mirror.etag.json'


def _load_etag_state() -> dict[str, dict]:
    path = RESULTANT_DIR / _ETAG_STATE_NAME
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding='utf-8'))
    except (ValueError, OSError):
        return {}
    return data if isinstance(data, dict) else {}


def _save_etag_state(state: dict[str, dict]) -> None:
    atomic_write(
        RESULTANT_DIR / _ETAG_STATE_NAME,
        json.dumps(dict(sorted(state.items())), ensure_ascii=False, sort_keys=True) + '\n',
    )


def _mirror_one(
    normalized: str, aliases: set[str], etag_state: dict[str, dict]
) -> tuple[str, set[str], str | None, bool, Exception | None, dict | None]:
    """下载单个脚本镜像。

    返回 (normalized, aliases, 相对路径或 None, 是否沿用本地旧文件, 末次异常, 新 ETag 状态)。
    不在工作线程里打日志，交给调用方按确定顺序输出。
    """
    rel = _local_relpath(normalized)
    dest = REPO_ROOT / rel
    if not dest.resolve().is_relative_to(SCRIPTS_ROOT.resolve()):
        # _local_relpath 已过滤，这里只是兜底：绝不写 scripts/ 以外
        return normalized, aliases, None, False, RuntimeError(f'路径越出 scripts/: {rel}'), None
    dest.parent.mkdir(parents=True, exist_ok=True)
    last_exc: Exception | None = None
    # 别名里可能留着 github.com/.../blob/... 这种网页地址：raw 失败时再去请求它，
    # 拿到的会是 200 的 HTML 页面，于是把网页当成 .js 发布出去。
    # 只回退到「规范化后不同」的别名（真正的备用源），并拒绝 HTML 正文。
    candidates = [normalized] + [
        alias for alias in sorted(aliases) if normalize_script_url(alias) != normalized
    ]
    prior = etag_state.get(normalized) or {}
    has_prior = bool(prior) and dest.is_file() and dest.stat().st_size > 0
    for candidate in candidates:
        try:
            new_state: dict | None = None
            if candidate == normalized:
                # 带 ETag/Last-Modified 条件请求：命中 304 就直接沿用本地文件，
                # 不再全量重下 98 个脚本（实测上游会因并发/频次 503）。
                body, etag, mtime = fetch_text_conditional(
                    candidate,
                    etag=prior.get('etag', '') if has_prior else '',
                    last_modified=prior.get('last_modified', '') if has_prior else '',
                    retries=3,
                )
                if body is None:
                    return normalized, aliases, rel, False, None, None
                if etag or mtime:
                    new_state = {'etag': etag, 'last_modified': mtime}
            else:
                body = fetch_text(candidate, retries=3)
            if not body.strip():
                raise ValueError('empty body')
            head = body.lstrip()[:200].lower()
            if head.startswith('<!doctype html') or head.startswith('<html'):
                raise ValueError('html response, not a script body')
            atomic_write(dest, body)
            return normalized, aliases, rel, False, None, new_state
        except Exception as exc:
            last_exc = exc
    if dest.is_file() and dest.stat().st_size > 0:
        return normalized, aliases, rel, True, last_exc, None
    return normalized, aliases, None, False, last_exc, None


def _merge_manifest_rows(new_rows: list[str]) -> list[str]:
    """把仍存在于磁盘的旧 manifest 行并回来。

    manifest 是 _heal_missing_mirrors 唯一的回溯来源。已镜像的地址会被
    _collect_script_urls 跳过下载，因此若不保留旧行，对应的记录就会被本次
    重写冲掉——实测 4 个脚本正是这样丢了记录、文件也没进仓库后无法自愈。
    """
    path = RESULTANT_DIR / 'script_mirror.manifest.tsv'
    seen = {
        parts[2]
        for parts in (r.split('\t') for r in new_rows)
        if len(parts) >= 4
    }
    kept = list(new_rows)
    if not path.is_file():
        return kept
    for line in path.read_text(encoding='utf-8').splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        rel = parts[2]
        if rel in seen or not (REPO_ROOT / rel).is_file():
            continue
        kept.append(line)
        seen.add(rel)
    return kept


def _download_scripts(groups: dict[str, set[str]]) -> dict[str, str]:
    """normalized url -> mirrored public url"""
    url_map: dict[str, str] = {}
    manifest_lines = [
        '# original\tnormalized\tlocal_path\tmirrored_url',
    ]
    ok = 0
    fail = 0

    etag_state = _load_etag_state()
    if groups:
        with ThreadPoolExecutor(max_workers=min(DOWNLOAD_WORKERS, len(groups))) as pool:
            results = list(pool.map(
                lambda item: _mirror_one(item[0], item[1], etag_state),
                sorted(groups.items()),
            ))
    else:
        results = []
    new_state = dict(etag_state)

    # pool.map 保持输入顺序，manifest 与计数因此与串行版本一致
    for normalized, aliases, rel, kept_existing, err, meta in results:
        if rel is None:
            log(f'vendor_scripts: FAIL {normalized} ({err})')
            fail += 1
            continue
        if kept_existing:
            log(f'vendor_scripts: keep existing {rel} ({err})')
        if meta:
            new_state[normalized] = meta
        ok += 1
        mirrored = _mirrored_url(rel)
        for alias in aliases:
            url_map[alias] = mirrored
        for sample in sorted(aliases)[:1]:
            manifest_lines.append(
                f'{sample}\t{normalized}\t{rel}\t{mirrored}'
            )

    rows = _merge_manifest_rows(manifest_lines[1:])
    manifest = '\n'.join([manifest_lines[0], *rows]) + '\n'
    atomic_write(RESULTANT_DIR / 'script_mirror.manifest.tsv', manifest)
    _save_etag_state(new_state)
    log(f'vendor_scripts: downloaded/kept {ok}, failed {fail}')
    return url_map


def _rewrite_modules(files: list[Path], url_map: dict[str, str]) -> int:
    changed = 0
    for path in files:
        if path.parent not in (MODULE_ROOT, VENDOR_ROOT):
            continue
        text = path.read_text(encoding='utf-8', errors='replace')

        def repl(match: re.Match[str]) -> str:
            prefix, url = match.group(1), match.group(2).strip()
            new_url = url_map.get(url) or url_map.get(normalize_script_url(url))
            if new_url and new_url != url:
                return prefix + new_url
            return match.group(0)

        new_text = SCRIPT_PATH_RE.sub(repl, text)
        if new_text != text:
            atomic_write(path, new_text)
            changed += 1
    return changed


def build() -> dict:
    files = _scan_module_files()
    groups = _collect_script_urls(files)
    _heal_missing_mirrors(files, groups)
    local_scripts = _count_local_scripts()
    if not groups:
        log(
            f'vendor_scripts: skip fetch, all script-path already mirrored '
            f'({local_scripts} local files)'
        )
        return {
            'scripts': 0,
            'mapped': 0,
            'modules_rewritten': 0,
            'local_scripts': local_scripts,
            'time': time.strftime('%Y-%m-%d %H:%M:%S'),
        }

    url_map = _download_scripts(groups)
    changed = _rewrite_modules(files, url_map)
    log(f'vendor_scripts: rewritten {changed} module files')
    return {
        'scripts': len(groups),
        'mapped': len(url_map),
        'modules_rewritten': changed,
        'local_scripts': local_scripts,
        'time': time.strftime('%Y-%m-%d %H:%M:%S'),
    }


def main() -> int:
    build()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
