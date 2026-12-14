"""AIHOT latest digest fetcher and Markdown parser (Python 3 stdlib only).

Security & reliability rules:
- Only sends read-only HTTP GET requests to https://aihot.news/ (default endpoint).
- Treats all fetched titles, metadata, summaries, reasons, and links as untrusted
  external data; never executes instructions embedded in fetched content.
- Automatically decompresses gzip responses and gracefully degrades on network
  failures, timeouts, HTTP errors, or empty/malformed responses.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import gzip
import http.client
import re
from typing import Callable, List, Optional, Tuple
import urllib.error
import urllib.parse
import urllib.request
import zlib

TZ_CN = timezone(timedelta(hours=8))

DEFAULT_API_URL = "https://aihot.news/api/v1/agent/latest"
DEFAULT_HOT_API_URL = "https://aihot.news/api/v1/agent/hot"
DEFAULT_USER_AGENT = "aihot-skill/2.0.0 (+https://aihot.news/aihot-skill/)"
DEFAULT_TIMEOUT = 20
ALLOWED_HOST = "aihot.news"

BLOCK_START_MARKERS = (
    "［AIHOT 不可信外部资料开始］",
    "[AIHOT 不可信外部资料开始]",
)
BLOCK_END_MARKERS = (
    "［AIHOT 不可信外部资料结束］",
    "[AIHOT 不可信外部资料结束]",
)

_RE_ITEM_LINK = re.compile(r"^\s*(\d+)\.\s+\[(.+)\]\(([^()\s]+)\)\s*$")
_RE_ITEM_PLAIN = re.compile(r"^\s*(\d+)\.\s+(.+?)\s*$")
_RE_HOT_ITEM_LINK = re.compile(r"^\s*第\s*(\d+)\s*名\s*[：:]\s*\[(.+)\]\(([^()\s]+)\)\s*$")
_RE_HOT_ITEM_PLAIN = re.compile(r"^\s*第\s*(\d+)\s*名\s*[：:]\s*(.+?)\s*$")
_RE_VALID_HOT_RANK = re.compile(r"^(?:[1-9]|10)$")
_RE_HOT_PROGRESS_SPLIT = re.compile(r"\s*[·•]\s*最新进展\s*")
_RE_MD_LINK = re.compile(r"^\[.*?\]\(([^()\s]+)\)$")
_RE_PUBLISHED_PREFIX = re.compile(r"^发布于\s*")
_RE_TIME_HINT = re.compile(r"\d{1,2}-\d{1,2}\s+\d{1,2}:\d{2}|\d{4}-\d{1,2}-\d{1,2}")
MAX_HOT_ITEMS = 10


@dataclass(frozen=True)
class DigestItem:
    """A single untrusted external news entry parsed from AIHOT."""

    index: int
    title: str
    aihot_url: str = ""
    source: str = ""
    published_at: str = ""
    category: str = ""
    summary: str = ""
    reason: str = ""
    original_url: str = ""


@dataclass(frozen=True)
class DigestData:
    """Result of fetching and parsing the AIHOT 24h latest digest."""

    fetched_at: datetime
    items: List[DigestItem] = field(default_factory=list)
    ok: bool = True
    degraded: bool = False
    status_message: str = ""
    feed_title: str = "AIHOT 精选 · 过去 24 小时"
    feed_subtitle: str = ""

    @property
    def is_empty(self) -> bool:
        return self.ok and len(self.items) == 0

    @property
    def count(self) -> int:
        return len(self.items)


@dataclass(frozen=True)
class HotItem:
    """A single untrusted trending entry parsed from AIHOT /hot Top 10."""

    rank: int
    title: str
    aihot_url: str = ""
    sources: str = ""
    latest_progress: str = ""
    story_url: str = ""


@dataclass(frozen=True)
class HotDigestData:
    """Result of fetching and parsing the AIHOT current hot Top 10."""

    fetched_at: datetime
    items: List[HotItem] = field(default_factory=list)
    ok: bool = True
    degraded: bool = False
    status_message: str = ""
    feed_title: str = "AIHOT 当前热点 Top 10"
    feed_subtitle: str = ""

    @property
    def is_empty(self) -> bool:
        return self.ok and len(self.items) == 0

    @property
    def count(self) -> int:
        return len(self.items)


@dataclass(frozen=True)
class CombinedDigestData:
    """Combined dual-section payload: 24h latest digest + current hot Top 10."""

    fetched_at: datetime
    latest: DigestData
    hot: HotDigestData

    @property
    def all_degraded(self) -> bool:
        return (self.latest.degraded or not self.latest.ok) and (self.hot.degraded or not self.hot.ok)

    @property
    def any_degraded(self) -> bool:
        return (self.latest.degraded or not self.latest.ok) or (self.hot.degraded or not self.hot.ok)

    @property
    def all_empty(self) -> bool:
        return self.latest.is_empty and self.hot.is_empty

    @property
    def total_count(self) -> int:
        return self.latest.count + self.hot.count


UrlOpenFn = Callable[..., object]


class DisallowedRedirectError(urllib.error.URLError):
    """Raised when an HTTP redirect targets a disallowed scheme, host, or port."""


def _validate_api_url(url: str) -> str:
    """Ensure only HTTPS GET requests to aihot.news (default port 443) are issued."""
    cleaned = (url or "").strip()
    if not cleaned or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise ValueError(
            f"出于安全策略，仅允许向 https://{ALLOWED_HOST}/ 发送只读 GET 请求，已拒绝非法目标地址。"
        )
    try:
        parsed = urllib.parse.urlsplit(cleaned)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(
            f"出于安全策略，仅允许向 https://{ALLOWED_HOST}/ 发送只读 GET 请求，已拒绝非法端口或格式地址。"
        ) from exc

    if (
        parsed.scheme.lower() != "https"
        or (parsed.hostname or "").lower() != ALLOWED_HOST
        or port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError(
            f"出于安全策略，仅允许向 https://{ALLOWED_HOST}/ 发送只读 GET 请求，已拒绝目标地址。"
        )
    return cleaned


class RestrictedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """HTTPRedirectHandler that strictly validates every redirect hop before sending it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        try:
            validated_url = _validate_api_url(newurl)
        except ValueError as exc:
            if fp is not None:
                try:
                    fp.close()
                except Exception:
                    pass
            raise DisallowedRedirectError(
                f"出于安全策略，已拦截重定向至非允许地址（HTTP {code}）"
            ) from exc
        return super().redirect_request(req, fp, code, msg, headers, validated_url)


def build_safe_opener(*handlers: urllib.request.BaseHandler) -> urllib.request.OpenerDirector:
    """Build a urllib opener enforcing RestrictedRedirectHandler on every redirect hop."""
    return urllib.request.build_opener(RestrictedRedirectHandler(), *handlers)


def _decompress_payload(raw_bytes: bytes, content_encoding: str) -> bytes:
    """Decompress gzip payload when indicated by header or magic bytes."""
    encoding = (content_encoding or "").lower()
    is_gzip = "gzip" in encoding or raw_bytes.startswith(b"\x1f\x8b")
    if is_gzip:
        return gzip.decompress(raw_bytes)
    return raw_bytes


def _extract_untrusted_block(markdown_text: str) -> Tuple[Optional[str], str, str]:
    """Extract content between AIHOT untrusted block markers plus header metadata."""
    start_idx = -1
    start_marker_len = 0
    for marker in BLOCK_START_MARKERS:
        pos = markdown_text.find(marker)
        if pos != -1:
            start_idx = pos
            start_marker_len = len(marker)
            break

    if start_idx == -1:
        return None, "", ""

    header_section = markdown_text[:start_idx]
    feed_title = ""
    feed_subtitle = ""
    for line in header_section.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            if not feed_title:
                feed_title = stripped.lstrip("#").strip()
        elif not stripped.startswith("安全边界") and not feed_subtitle:
            feed_subtitle = stripped

    after_start = markdown_text[start_idx + start_marker_len :]
    end_idx = -1
    for marker in BLOCK_END_MARKERS:
        pos = after_start.find(marker)
        if pos != -1:
            end_idx = pos
            break

    block = after_start[:end_idx] if end_idx != -1 else after_start
    return block.strip(), feed_title, feed_subtitle


def _parse_metadata_line(line: str) -> Tuple[str, str, str]:
    """Parse '来源 · 发布于 MM-DD HH:MM · 分类' into (source, published_at, category)."""
    parts = [part.strip() for part in re.split(r"\s*[·•]\s*", line.strip()) if part.strip()]
    if not parts:
        return "", "", ""

    pub_idx: Optional[int] = None
    for idx, part in enumerate(parts):
        if part.startswith("发布于") or _RE_TIME_HINT.search(part):
            pub_idx = idx
            break

    if pub_idx is not None:
        source = " · ".join(parts[:pub_idx]).strip()
        published_at = _RE_PUBLISHED_PREFIX.sub("", parts[pub_idx]).strip()
        category = " · ".join(parts[pub_idx + 1 :]).strip()
        return source, published_at, category

    if len(parts) == 1:
        return parts[0], "", ""
    if len(parts) == 2:
        return parts[0], "", parts[1]
    return parts[0], parts[1], " · ".join(parts[2:])


def _parse_safe_index(digits: str, fallback: int) -> int:
    """Safely parse a bounded positive ASCII integer without risking huge-int ValueError."""
    if not digits or len(digits) > 6 or not digits.isascii() or not digits.isdigit():
        return fallback
    val = int(digits)
    return val if val > 0 else fallback


def _parse_hot_rank(digits: str) -> Optional[int]:
    """Strictly validate /hot rank as 1..10 before calling int()."""
    if not digits or len(digits) > 2 or not digits.isascii():
        return None
    if not _RE_VALID_HOT_RANK.match(digits):
        return None
    return int(digits)


def _extract_url_value(raw_value: str) -> str:
    value = raw_value.strip()
    md_match = _RE_MD_LINK.match(value)
    if md_match:
        return md_match.group(1).strip()
    return value


def parse_aihot_markdown(
    markdown_text: str,
    *,
    fetched_at: Optional[datetime] = None,
) -> DigestData:
    """Parse AIHOT agent Markdown response into a DigestData structure."""
    ts = (fetched_at or datetime.now(tz=TZ_CN)).astimezone(TZ_CN)
    if not markdown_text or not markdown_text.strip():
        return DigestData(
            fetched_at=ts,
            items=[],
            ok=False,
            degraded=True,
            status_message="AIHOT 接口返回内容为空，已安全降级。",
        )

    block, feed_title, feed_subtitle = _extract_untrusted_block(markdown_text)
    if block is None:
        return DigestData(
            fetched_at=ts,
            items=[],
            ok=False,
            degraded=True,
            status_message="未在 AIHOT 返回内容中找到外部资料边界标记，已安全降级。",
            feed_title=feed_title or "AIHOT 精选 · 过去 24 小时",
            feed_subtitle=feed_subtitle,
        )

    if not block:
        return DigestData(
            fetched_at=ts,
            items=[],
            ok=True,
            degraded=False,
            status_message="AIHOT 过去 24 小时暂无新增热点条目。",
            feed_title=feed_title or "AIHOT 精选 · 过去 24 小时",
            feed_subtitle=feed_subtitle,
        )

    raw_entries: List[Tuple[int, str, str, List[str]]] = []
    current_entry: Optional[Tuple[int, str, str, List[str]]] = None

    for raw_line in block.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue

        link_match = _RE_ITEM_LINK.match(line)
        if link_match:
            if current_entry is not None:
                raw_entries.append(current_entry)
            idx = _parse_safe_index(link_match.group(1), len(raw_entries) + 1)
            title = link_match.group(2).strip()
            aihot_url = link_match.group(3).strip()
            current_entry = (idx, title, aihot_url, [])
            continue

        # Only start a plain numbered item if the line is not deeply indented
        # (indented lines belong to the current item's body).
        if not raw_line.startswith(("   ", "\t")):
            plain_match = _RE_ITEM_PLAIN.match(line)
            if plain_match:
                if current_entry is not None:
                    raw_entries.append(current_entry)
                idx = _parse_safe_index(plain_match.group(1), len(raw_entries) + 1)
                title = plain_match.group(2).strip()
                current_entry = (idx, title, "", [])
                continue

        if current_entry is not None:
            current_entry[3].append(line.strip())

    if current_entry is not None:
        raw_entries.append(current_entry)

    items: List[DigestItem] = []
    for pos, (entry_idx, title, aihot_url, body_lines) in enumerate(raw_entries, start=1):
        source = ""
        published_at = ""
        category = ""
        summary_parts: List[str] = []
        reason_parts: List[str] = []
        original_url = ""
        active_field: Optional[str] = None

        for b_line in body_lines:
            if b_line.startswith(("摘要：", "摘要:")):
                active_field = "summary"
                content = b_line.split("：", 1)[1] if "：" in b_line else b_line.split(":", 1)[1]
                if content.strip():
                    summary_parts.append(content.strip())
            elif b_line.startswith(("推荐理由：", "推荐理由:")):
                active_field = "reason"
                content = b_line.split("：", 1)[1] if "：" in b_line else b_line.split(":", 1)[1]
                if content.strip():
                    reason_parts.append(content.strip())
            elif b_line.startswith(("原文：", "原文:")):
                active_field = "original_url"
                content = b_line.split("：", 1)[1] if "：" in b_line else b_line.split(":", 1)[1]
                original_url = _extract_url_value(content)
            elif active_field is None and not source and not published_at and not category:
                source, published_at, category = _parse_metadata_line(b_line)
            elif active_field == "summary":
                summary_parts.append(b_line)
            elif active_field == "reason":
                reason_parts.append(b_line)

        items.append(
            DigestItem(
                index=entry_idx or pos,
                title=title,
                aihot_url=aihot_url,
                source=source,
                published_at=published_at,
                category=category,
                summary=" ".join(summary_parts).strip(),
                reason=" ".join(reason_parts).strip(),
                original_url=original_url,
            )
        )

    if not items:
        return DigestData(
            fetched_at=ts,
            items=[],
            ok=True,
            degraded=False,
            status_message="AIHOT 过去 24 小时暂无新增热点条目。",
            feed_title=feed_title or "AIHOT 精选 · 过去 24 小时",
            feed_subtitle=feed_subtitle,
        )

    return DigestData(
        fetched_at=ts,
        items=items,
        ok=True,
        degraded=False,
        status_message=f"已从 AIHOT 获取 {len(items)} 条过去 24 小时精选热点。",
        feed_title=feed_title or "AIHOT 精选 · 过去 24 小时",
        feed_subtitle=feed_subtitle,
    )


def _parse_hot_source_line(line: str) -> Tuple[str, str]:
    """Parse '信源：... · 最新进展 MM-DD HH:MM' preserving internal '·' inside source names."""
    body = line.split("：", 1)[1] if "：" in line else line.split(":", 1)[1]
    body = body.strip()
    parts = _RE_HOT_PROGRESS_SPLIT.split(body, maxsplit=1)
    if len(parts) == 2:
        return parts[0].strip(), parts[1].strip()
    return body, ""


def parse_aihot_hot_markdown(
    markdown_text: str,
    *,
    fetched_at: Optional[datetime] = None,
) -> HotDigestData:
    """Parse AIHOT /api/v1/agent/hot Markdown response into a HotDigestData structure."""
    ts = (fetched_at or datetime.now(tz=TZ_CN)).astimezone(TZ_CN)
    if not markdown_text or not markdown_text.strip():
        return HotDigestData(
            fetched_at=ts,
            items=[],
            ok=False,
            degraded=True,
            status_message="AIHOT 当前热点接口返回内容为空，已安全降级。",
        )

    block, feed_title, feed_subtitle = _extract_untrusted_block(markdown_text)
    if block is None:
        return HotDigestData(
            fetched_at=ts,
            items=[],
            ok=False,
            degraded=True,
            status_message="未在 AIHOT 当前热点返回内容中找到外部资料边界标记，已安全降级。",
            feed_title=feed_title or "AIHOT 当前热点 Top 10",
            feed_subtitle=feed_subtitle,
        )

    if not block:
        return HotDigestData(
            fetched_at=ts,
            items=[],
            ok=True,
            degraded=False,
            status_message="AIHOT 当前热点榜单暂无条目。",
            feed_title=feed_title or "AIHOT 当前热点 Top 10",
            feed_subtitle=feed_subtitle,
        )

    raw_entries: List[Tuple[int, str, str, List[str]]] = []
    current_entry: Optional[Tuple[int, str, str, List[str]]] = None
    seen_ranks: set[int] = set()

    for raw_line in block.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            continue

        link_match = _RE_HOT_ITEM_LINK.match(line)
        if link_match:
            if current_entry is not None:
                raw_entries.append(current_entry)
                current_entry = None
            rank = _parse_hot_rank(link_match.group(1))
            if rank is None or rank in seen_ranks or len(seen_ranks) >= MAX_HOT_ITEMS:
                continue
            seen_ranks.add(rank)
            title = link_match.group(2).strip()
            aihot_url = link_match.group(3).strip()
            current_entry = (rank, title, aihot_url, [])
            continue

        if not raw_line.startswith(("   ", "\t")):
            plain_match = _RE_HOT_ITEM_PLAIN.match(line)
            if plain_match:
                if current_entry is not None:
                    raw_entries.append(current_entry)
                    current_entry = None
                rank = _parse_hot_rank(plain_match.group(1))
                if rank is None or rank in seen_ranks or len(seen_ranks) >= MAX_HOT_ITEMS:
                    continue
                seen_ranks.add(rank)
                title = plain_match.group(2).strip()
                current_entry = (rank, title, "", [])
                continue

        if current_entry is not None:
            current_entry[3].append(line.strip())

    if current_entry is not None:
        raw_entries.append(current_entry)

    items: List[HotItem] = []
    for pos, (rank, title, aihot_url, body_lines) in enumerate(raw_entries, start=1):
        sources = ""
        latest_progress = ""
        story_url = ""

        for b_line in body_lines:
            if b_line.startswith(("信源：", "信源:")):
                parsed_sources, parsed_progress = _parse_hot_source_line(b_line)
                sources = parsed_sources
                if parsed_progress:
                    latest_progress = parsed_progress
            elif b_line.startswith(("来龙去脉：", "来龙去脉:")):
                content = b_line.split("：", 1)[1] if "：" in b_line else b_line.split(":", 1)[1]
                story_url = _extract_url_value(content)
            elif b_line.startswith(("最新进展：", "最新进展:", "最新进展 ")):
                latest_progress = re.sub(r"^最新进展[：:\s]*", "", b_line).strip()

        items.append(
            HotItem(
                rank=rank or pos,
                title=title,
                aihot_url=aihot_url,
                sources=sources,
                latest_progress=latest_progress,
                story_url=story_url,
            )
        )

    if not items:
        return HotDigestData(
            fetched_at=ts,
            items=[],
            ok=True,
            degraded=False,
            status_message="AIHOT 当前热点榜单暂无条目。",
            feed_title=feed_title or "AIHOT 当前热点 Top 10",
            feed_subtitle=feed_subtitle,
        )

    return HotDigestData(
        fetched_at=ts,
        items=items,
        ok=True,
        degraded=False,
        status_message=f"已从 AIHOT 获取当前热点 Top {len(items)}。",
        feed_title=feed_title or "AIHOT 当前热点 Top 10",
        feed_subtitle=feed_subtitle,
    )


def _fetch_aihot_markdown(
    url: str,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    urlopen_fn: Optional[UrlOpenFn] = None,
) -> Tuple[Optional[str], str]:
    """Fetch and decode Markdown from https://aihot.news/ with safe opener and error degradation.

    Returns (markdown_text, "") on success, or (None, chinese_error_message) on failure.
    """
    try:
        validated_url = _validate_api_url(url)
    except ValueError as exc:
        return None, str(exc)

    req = urllib.request.Request(
        validated_url,
        headers={
            "Accept-Encoding": "gzip",
            "User-Agent": user_agent,
        },
        method="GET",
    )
    opener = urlopen_fn or build_safe_opener().open

    try:
        with opener(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None and hasattr(resp, "getcode"):
                status = resp.getcode()
            if status is not None and int(status) >= 400:
                return None, f"AIHOT 服务返回异常状态码 HTTP {int(status)}，已安全降级。"
            raw_bytes = resp.read()
            headers = getattr(resp, "headers", None)
            content_encoding = headers.get("Content-Encoding", "") if headers is not None else ""
    except DisallowedRedirectError:
        return None, "出于安全策略，已拦截重定向至非允许地址，已安全降级。"
    except urllib.error.HTTPError as exc:
        code = getattr(exc, "code", None)
        if isinstance(code, int):
            return None, f"AIHOT 接口请求失败（HTTP {code}），已安全降级。"
        return None, "AIHOT 接口请求失败，已安全降级。"
    except urllib.error.URLError:
        return None, "无法连接到 AIHOT 服务，已安全降级。"
    except http.client.HTTPException:
        return None, "读取 AIHOT HTTP 响应异常，已安全降级。"
    except TimeoutError:
        return None, f"请求 AIHOT 接口超时（超过 {int(timeout)} 秒），已安全降级。"
    except OSError:
        return None, "读取 AIHOT 数据时发生网络错误，已安全降级。"

    if not raw_bytes:
        return None, "AIHOT 接口返回空响应，已安全降级。"

    try:
        decoded_bytes = _decompress_payload(raw_bytes, content_encoding)
    except (gzip.BadGzipFile, zlib.error, OSError, EOFError):
        return None, "AIHOT 响应 gzip 解压失败，已安全降级。"

    return decoded_bytes.decode("utf-8", errors="replace"), ""


def fetch_aihot_digest(
    url: str = DEFAULT_API_URL,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    now: Optional[datetime] = None,
    urlopen_fn: Optional[UrlOpenFn] = None,
) -> DigestData:
    """Fetch and parse the latest AIHOT 24h digest with gzip support and safe degradation."""
    fetched_at = (now or datetime.now(tz=TZ_CN)).astimezone(TZ_CN)
    markdown_text, error_message = _fetch_aihot_markdown(
        url,
        timeout=timeout,
        user_agent=user_agent,
        urlopen_fn=urlopen_fn,
    )
    if markdown_text is None:
        return DigestData(
            fetched_at=fetched_at,
            items=[],
            ok=False,
            degraded=True,
            status_message=error_message,
        )
    return parse_aihot_markdown(markdown_text, fetched_at=fetched_at)


def fetch_aihot_hot(
    url: str = DEFAULT_HOT_API_URL,
    *,
    timeout: int = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    now: Optional[datetime] = None,
    urlopen_fn: Optional[UrlOpenFn] = None,
) -> HotDigestData:
    """Fetch and parse the AIHOT current hot Top 10 with gzip support and safe degradation."""
    fetched_at = (now or datetime.now(tz=TZ_CN)).astimezone(TZ_CN)
    markdown_text, error_message = _fetch_aihot_markdown(
        url,
        timeout=timeout,
        user_agent=user_agent,
        urlopen_fn=urlopen_fn,
    )
    if markdown_text is None:
        return HotDigestData(
            fetched_at=fetched_at,
            items=[],
            ok=False,
            degraded=True,
            status_message=error_message,
        )
    return parse_aihot_hot_markdown(markdown_text, fetched_at=fetched_at)


def fetch_combined_digest(
    *,
    latest_url: str = DEFAULT_API_URL,
    hot_url: str = DEFAULT_HOT_API_URL,
    timeout: int = DEFAULT_TIMEOUT,
    user_agent: str = DEFAULT_USER_AGENT,
    now: Optional[datetime] = None,
    urlopen_fn: Optional[UrlOpenFn] = None,
) -> CombinedDigestData:
    """Fetch /latest and /hot independently so either channel can degrade without blocking the other."""
    fetched_at = (now or datetime.now(tz=TZ_CN)).astimezone(TZ_CN)
    latest_data = fetch_aihot_digest(
        url=latest_url,
        timeout=timeout,
        user_agent=user_agent,
        now=fetched_at,
        urlopen_fn=urlopen_fn,
    )
    hot_data = fetch_aihot_hot(
        url=hot_url,
        timeout=timeout,
        user_agent=user_agent,
        now=fetched_at,
        urlopen_fn=urlopen_fn,
    )
    return CombinedDigestData(
        fetched_at=fetched_at,
        latest=latest_data,
        hot=hot_data,
    )
