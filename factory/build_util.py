# -*- coding: utf-8 -*-
"""构建流水线公共工具：HTTP 拉取、列表读写、原子写入、计时日志。"""

from __future__ import annotations

import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Iterable, TypeVar

import requests

FACTORY_ROOT = Path(__file__).resolve().parent
RESULTANT_DIR = FACTORY_ROOT / 'resultant'

USER_AGENT = (
    'Mozilla/5.0 (compatible; Shadowrocket-ADBlock-Rules-Forever/build; +https://github.com/)'
)
DEFAULT_TIMEOUT = (12, 90)
DEFAULT_RETRIES = 5

T = TypeVar('T')


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def fetch_text(url: str, *, retries: int = DEFAULT_RETRIES) -> str:
    headers = {'User-Agent': USER_AGENT}
    last_status = 0
    for attempt in range(retries):
        try:
            r = requests.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
            last_status = r.status_code
            if r.status_code == 200:
                r.encoding = r.apparent_encoding or 'utf-8'
                return r.text
        except requests.RequestException as exc:
            last_status = 0
            log(f'fetch retry {attempt + 1}/{retries} {url}: {exc}')
        time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f'fetch failed {url} (last status {last_status})')


def fetch_text_conditional(
    url: str,
    *,
    etag: str = '',
    last_modified: str = '',
    retries: int = DEFAULT_RETRIES,
) -> tuple[str | None, str, str]:
    """带 ETag / Last-Modified 的条件请求。

    返回 (body, etag, last_modified)。命中 304 时 body 为 None，表示内容未变、
    调用方应保留本地现有文件——避免每次构建全量重下 98 个镜像脚本。
    """
    headers = {'User-Agent': USER_AGENT}
    if etag:
        headers['If-None-Match'] = etag
    if last_modified:
        headers['If-Modified-Since'] = last_modified
    last_status = 0
    for attempt in range(retries):
        try:
            r = requests.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
            last_status = r.status_code
            if r.status_code == 304:
                return None, etag, last_modified
            if r.status_code == 200:
                r.encoding = r.apparent_encoding or 'utf-8'
                return r.text, r.headers.get('ETag', ''), r.headers.get('Last-Modified', '')
        except requests.RequestException as exc:
            last_status = 0
            log(f'fetch retry {attempt + 1}/{retries} {url}: {exc}')
        time.sleep(min(2 ** attempt, 8))
    raise RuntimeError(f'fetch failed {url} (last status {last_status})')


def fetch_text_parallel(
    urls: Iterable[str], *, workers: int = 4, ignore_errors: bool = False
) -> dict[str, str]:
    """并行拉取多个 URL。

    ignore_errors=True 时跳过失败的地址（结果缺少该 key），由调用方判断
    能否用剩余数据降级构建；默认失败直接抛出，保持原有严格行为。
    """
    url_list = list(urls)
    out: dict[str, str] = {}
    with ThreadPoolExecutor(max_workers=min(workers, len(url_list) or 1)) as pool:
        futures = {pool.submit(fetch_text, u): u for u in url_list}
        for fut in as_completed(futures):
            url = futures[fut]
            if ignore_errors:
                try:
                    out[url] = fut.result()
                except Exception as exc:
                    log(f'fetch skipped {url}: {exc}')
            else:
                out[url] = fut.result()
    return out


def run_parallel(tasks: dict[str, Callable[[], T]], *, workers: int | None = None) -> dict[str, T]:
    """并行执行多个构建步骤，返回 {name: result}。"""
    if not tasks:
        return {}
    w = workers or len(tasks)
    out: dict[str, T] = {}
    with ThreadPoolExecutor(max_workers=w) as pool:
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        for fut in as_completed(futures):
            name = futures[fut]
            out[name] = fut.result()
    return out


def read_lines(path: str | Path) -> list[str]:
    with open(path, 'r', encoding='utf-8') as fp:
        return fp.read().splitlines()


def read_entries(path: str | Path) -> list[str]:
    """读取列表文件：跳过空行与 # 注释，并 strip。"""
    entries: list[str] = []
    for line in read_lines(path):
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        entries.append(line)
    return entries


def atomic_write(path: str | Path, content: str) -> None:
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + '.tmp')
    tmp.write_text(content, encoding='utf-8')
    tmp.replace(dest)


def write_list(path: str | Path, header: str, items: Iterable[str]) -> int:
    lines = sorted(set(items))
    body = header.rstrip('\n') + '\n' + '\n'.join(lines) + '\n'
    atomic_write(path, body)
    return len(lines)
