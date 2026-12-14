"""HTML and plain-text email renderer for AIHOT daily digest (Python 3 stdlib only).

Layout & security constraints:
- Pure inline CSS + table layout (main container width:100%; max-width:640px),
  compatible with 163 Mail web, mobile apps, and Outlook desktop.
- Zero external CSS/JS/fonts/images.
- All untrusted external text is strictly HTML-escaped.
- All external URLs are validated to allow ONLY http:// and https:// with a
  non-empty host, blocking javascript:, data:, vbscript:, file:, and control chars.
- Supports normal, empty, and degraded states without crashing.
"""

from __future__ import annotations

from collections import Counter
from datetime import date
import html
import posixpath
import re
from typing import Dict, List, Optional, Tuple, Union
import urllib.parse

from fetcher import CombinedDigestData, DigestData, DigestItem, HotDigestData, HotItem

WEEKDAY_CN = ("周一", "周二", "周三", "周四", "周五", "周六", "周日")
FONT_STACK = "-apple-system,'Segoe UI','Microsoft YaHei','PingFang SC',Helvetica,Arial,sans-serif"

CATEGORY_BADGE_STYLES: Dict[str, Tuple[str, str]] = {
    "行业": ("#E8F0FE", "#2F6FED"),
    "产品": ("#E7F5EE", "#1E8E5A"),
    "研究": ("#F3EBFE", "#6E3EC9"),
    "论文": ("#F3EBFE", "#6E3EC9"),
    "开源": ("#FDF3E3", "#B26A00"),
    "模型": ("#E6F4F7", "#0F6C82"),
    "政策": ("#FDECEA", "#C0392B"),
}
DEFAULT_CATEGORY_STYLE: Tuple[str, str] = ("#EEF1F5", "#526274")

_RE_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_RE_LOCAL_PATH_HINT = re.compile(
    r"(?:[A-Za-z]:[\\/]|\\\\|/(?:Users|home|etc|var|tmp|opt|root)/|file://)",
    re.IGNORECASE,
)


def _sanitize_status_message(message: str, fallback: str) -> str:
    """Ensure degraded status messages rendered into public HTML never leak local paths."""
    text = (message or "").strip()
    if not text or _RE_LOCAL_PATH_HINT.search(text):
        return fallback
    return text


def escape_html(value: object) -> str:
    """Strictly HTML-escape untrusted external text for body and attributes."""
    if value is None:
        return ""
    return html.escape(str(value), quote=True)


def _is_disallowed_aihot_api_url(parsed: urllib.parse.SplitResult) -> bool:
    """Return True if parsed URL points to an internal aihot.news /api/ endpoint."""
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if hostname != "aihot.news" and not hostname.endswith(".aihot.news"):
        return False
    raw_path = parsed.path or ""
    for candidate_path in (raw_path, urllib.parse.unquote(raw_path)):
        collapsed = re.sub(r"/+", "/", candidate_path.replace("\\", "/")).lower()
        normalized = posixpath.normpath(collapsed) if collapsed else ""
        if (
            collapsed == "/api"
            or collapsed.startswith("/api/")
            or normalized == "/api"
            or normalized.startswith("/api/")
        ):
            return True
    return False


def sanitize_url(raw_url: Optional[str]) -> str:
    """Allow only clean http:// or https:// URLs with a valid host, excluding aihot.news /api/ paths.

    Returns an empty string for any unsafe, malformed, non-HTTP(S), percent-encoded host,
    or internal AIHOT API URL (such as javascript:, data:, vbscript:, file:, //...,
    https://aihot%2enews/..., or https://aihot.news./api/...).
    """
    if not raw_url:
        return ""
    candidate = str(raw_url).strip()
    if not candidate or _RE_CONTROL_CHARS.search(candidate):
        return ""
    if any(ch.isspace() for ch in candidate):
        return ""

    try:
        parsed = urllib.parse.urlsplit(candidate)
    except ValueError:
        return ""

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return ""
    if not parsed.netloc or not parsed.hostname:
        return ""
    if "%" in parsed.hostname:
        return ""
    if not parsed.hostname.rstrip("."):
        return ""
    if _is_disallowed_aihot_api_url(parsed):
        return ""
    return candidate


def format_report_date(d: date) -> str:
    return f"{d.year} 年 {d.month} 月 {d.day} 日（{WEEKDAY_CN[d.weekday()]}）"


def build_email_subject(
    data: Union[DigestData, CombinedDigestData],
    report_date: Optional[date] = None,
) -> str:
    target_date = report_date or data.fetched_at.date()
    date_str = target_date.strftime("%Y-%m-%d")

    if isinstance(data, CombinedDigestData):
        latest_bad = data.latest.degraded or not data.latest.ok
        hot_bad = data.hot.degraded or not data.hot.ok
        if latest_bad and hot_bad:
            return f"AI 综合热点日报 · {date_str}（数据源降级）"
        if latest_bad:
            return f"AI 综合热点日报 · {date_str}（部分降级 · 热点 Top {data.hot.count}）"
        if hot_bad:
            return f"AI 综合热点日报 · {date_str}（部分降级 · 精选 {data.latest.count} 条）"
        if data.all_empty:
            return f"AI 综合热点日报 · {date_str}（暂无更新）"
        parts: List[str] = []
        if data.latest.count:
            parts.append(f"精选 {data.latest.count} 条")
        if data.hot.count:
            parts.append(f"热点 Top {data.hot.count}")
        return f"AI 综合热点日报 · {date_str}（{' + '.join(parts)}）"

    if data.degraded or not data.ok:
        return f"AI 综合热点日报 · {date_str}（数据源降级）"
    if data.is_empty:
        return f"AI 综合热点日报 · {date_str}（暂无更新）"
    return f"AI 综合热点日报 · {date_str}（{data.count} 条精选）"


def _build_combined_overview_banner(data: CombinedDigestData) -> Tuple[str, str, str, str]:
    """Return (text, bg_color, border_color, text_color) for dual-section digest."""
    latest_bad = data.latest.degraded or not data.latest.ok
    hot_bad = data.hot.degraded or not data.hot.ok

    if latest_bad and hot_bad:
        latest_msg = _sanitize_status_message(data.latest.status_message, "24 小时精选数据源不可用")
        hot_msg = _sanitize_status_message(data.hot.status_message, "当前热点 Top 10 数据源不可用")
        return (
            f"双路数据源均降级提醒：过去 24 小时精选（{latest_msg}）；当前热点 Top 10（{hot_msg}）。",
            "#FDECEA",
            "#C0392B",
            "#7F1D1D",
        )

    if latest_bad:
        latest_msg = _sanitize_status_message(data.latest.status_message, "拉取失败，已安全降级")
        hot_summary = (
            f"正常（共 {data.hot.count} 条）" if data.hot.count else "正常（暂无条目）"
        )
        return (
            f"部分数据源降级提醒：过去 24 小时精选异常（{latest_msg}）；当前热点 Top 10 {hot_summary}，以下正常展示可用板块。",
            "#FDF3E3",
            "#B26A00",
            "#6B4200",
        )

    if hot_bad:
        hot_msg = _sanitize_status_message(data.hot.status_message, "拉取失败，已安全降级")
        latest_summary = (
            f"正常（共 {data.latest.count} 条）" if data.latest.count else "正常（暂无更新）"
        )
        return (
            f"部分数据源降级提醒：过去 24 小时精选{latest_summary}；当前热点 Top 10 异常（{hot_msg}），以下正常展示可用板块。",
            "#FDF3E3",
            "#B26A00",
            "#6B4200",
        )

    if data.all_empty:
        return (
            "过去 24 小时精选与当前热点榜单均暂无新增条目，待有更新后将在次日推送。",
            "#FDF3E3",
            "#B26A00",
            "#6B4200",
        )

    categories = [item.category for item in data.latest.items if item.category]
    cat_summary = ""
    if categories:
        counts = Counter(categories)
        cat_parts = [f"{cat} {cnt} 条" for cat, cnt in counts.items()]
        cat_summary = f"（涵盖 {'、'.join(cat_parts)}）"

    return (
        f"本期收录过去 24 小时精选 {data.latest.count} 条{cat_summary}，以及当前热点 Top {data.hot.count} 榜单。",
        "#F0F5FF",
        "#2F6FED",
        "#1B2430",
    )


def _build_overview_banner(data: DigestData) -> Tuple[str, str, str, str]:
    """Return (text, bg_color, border_color, text_color) for the top overview banner."""
    if data.degraded or not data.ok:
        msg = _sanitize_status_message(data.status_message, "AIHOT 数据源暂时不可用，已安全降级。")
        return (
            f"数据源降级提醒：{msg}",
            "#FDECEA",
            "#C0392B",
            "#7F1D1D",
        )
    if data.is_empty:
        return (
            "过去 24 小时 AIHOT 暂无新增精选热点，待有更新后将在次日推送。",
            "#FDF3E3",
            "#B26A00",
            "#6B4200",
        )

    categories = [item.category for item in data.items if item.category]
    cat_summary = ""
    if categories:
        counts = Counter(categories)
        cat_parts = [f"{cat} {cnt} 条" for cat, cnt in counts.items()]
        cat_summary = f"（涵盖 {'、'.join(cat_parts)}）"
    return (
        f"本期收录过去 24 小时 AI 综合热点 {data.count} 条{cat_summary}，按发布时间从新到旧排列。",
        "#F0F5FF",
        "#2F6FED",
        "#1B2430",
    )


def _render_category_badge(category: str) -> str:
    if not category:
        return ""
    bg_color, fg_color = CATEGORY_BADGE_STYLES.get(category, DEFAULT_CATEGORY_STYLE)
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:10px;'
        f'background-color:{bg_color};color:{fg_color};font-size:12px;line-height:18px;'
        f'font-weight:bold;white-space:nowrap;">{escape_html(category)}</span>'
    )


def _render_item_card(item: DigestItem, display_index: int, is_last: bool) -> str:
    safe_aihot_url = sanitize_url(item.aihot_url)
    safe_original_url = sanitize_url(item.original_url)

    escaped_title = escape_html(item.title or "（无标题）")
    if safe_aihot_url:
        title_html = (
            f'<a href="{escape_html(safe_aihot_url)}" target="_blank" rel="noopener noreferrer" '
            f'style="color:#16324F;text-decoration:none;font-weight:bold;">{escaped_title}</a>'
        )
    else:
        title_html = f'<span style="color:#16324F;font-weight:bold;">{escaped_title}</span>'

    meta_parts: List[str] = []
    if item.source:
        meta_parts.append(item.source)
    if item.published_at:
        meta_parts.append(f"北京时间 {item.published_at}")
    meta_html = ""
    if meta_parts:
        meta_html = (
            f'<tr><td style="padding:6px 0 0 0;font-family:{FONT_STACK};'
            f'font-size:12px;line-height:18px;color:#6B7A8C;">'
            f'{escape_html(" · ".join(meta_parts))}</td></tr>'
        )

    summary_html = ""
    if item.summary:
        summary_html = (
            f'<tr><td style="padding:10px 0 0 0;font-family:{FONT_STACK};'
            f'font-size:14px;line-height:22px;color:#2C3A4B;">'
            f'{escape_html(item.summary)}</td></tr>'
        )

    reason_html = ""
    if item.reason:
        reason_html = (
            '<tr><td style="padding:10px 0 0 0;">'
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;background-color:#F7F9FC;border-left:3px solid #2F6FED;">'
            '<tr><td style="padding:8px 12px;'
            f'font-family:{FONT_STACK};font-size:13px;line-height:20px;color:#465568;">'
            f'<strong style="color:#16324F;">推荐理由：</strong>{escape_html(item.reason)}'
            '</td></tr></table></td></tr>'
        )

    link_cells: List[str] = []
    if safe_aihot_url:
        link_cells.append(
            f'<a href="{escape_html(safe_aihot_url)}" target="_blank" rel="noopener noreferrer" '
            f'style="display:inline-block;padding:4px 10px;border:1px solid #C9DCEF;'
            f'border-radius:4px;background-color:#F0F5FF;color:#2F6FED;font-size:12px;'
            f'line-height:18px;text-decoration:none;">在 AIHOT 查看</a>'
        )
    if safe_original_url:
        spacer = "&nbsp;&nbsp;" if link_cells else ""
        link_cells.append(
            f'{spacer}<a href="{escape_html(safe_original_url)}" target="_blank" rel="noopener noreferrer" '
            f'style="display:inline-block;padding:4px 10px;border:1px solid #E3E8EF;'
            f'border-radius:4px;background-color:#FFFFFF;color:#526274;font-size:12px;'
            f'line-height:18px;text-decoration:none;">查看原文</a>'
        )

    links_html = ""
    if link_cells:
        links_html = (
            f'<tr><td style="padding:12px 0 0 0;font-family:{FONT_STACK};">'
            + "".join(link_cells)
            + "</td></tr>"
        )

    badge_html = _render_category_badge(item.category)
    right_cell = (
        f'<td align="right" valign="middle" style="padding-left:8px;white-space:nowrap;">{badge_html}</td>'
        if badge_html
        else ""
    )

    divider_style = "" if is_last else "border-bottom:1px solid #EDF0F4;"
    index_label = f"{display_index:02d}"

    return (
        f'<tr><td style="padding:16px 0;{divider_style}">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">'
        '<tr><td>'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">'
        '<tr>'
        f'<td valign="middle" style="font-family:{FONT_STACK};">'
        f'<span style="display:inline-block;padding:1px 7px;border-radius:10px;'
        f'background-color:#EDF2F8;color:#16324F;font-size:12px;line-height:18px;'
        f'font-weight:bold;">#{index_label}</span>'
        '</td>'
        f'{right_cell}'
        '</tr></table>'
        '</td></tr>'
        f'<tr><td style="padding:8px 0 0 0;font-family:{FONT_STACK};'
        f'font-size:16px;line-height:24px;color:#16324F;">{title_html}</td></tr>'
        f'{meta_html}'
        f'{summary_html}'
        f'{reason_html}'
        f'{links_html}'
        '</table>'
        '</td></tr>'
    )


def _render_state_box(title: str, detail: str, *, is_error: bool) -> str:
    if is_error:
        bg_color = "#FFF8F7"
        border_color = "#F3C6C2"
        title_color = "#C0392B"
        text_color = "#5C3A38"
    else:
        bg_color = "#FAFBFC"
        border_color = "#E3E8EF"
        title_color = "#526274"
        text_color = "#6B7A8C"

    return (
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">'
        f'<tr><td align="center" style="padding:26px 18px;background-color:{bg_color};'
        f'border:1px dashed {border_color};font-family:{FONT_STACK};">'
        f'<div style="font-size:15px;line-height:22px;font-weight:bold;color:{title_color};">'
        f'{escape_html(title)}</div>'
        f'<div style="padding-top:8px;font-size:13px;line-height:20px;color:{text_color};">'
        f'{escape_html(detail)}</div>'
        '</td></tr></table>'
    )


def _render_hot_rank_badge(rank: int) -> str:
    if rank == 1:
        bg_color, fg_color = "#16324F", "#FFFFFF"
    elif rank == 2:
        bg_color, fg_color = "#2F6FED", "#FFFFFF"
    elif rank == 3:
        bg_color, fg_color = "#0F6C82", "#FFFFFF"
    else:
        bg_color, fg_color = "#EDF2F8", "#16324F"
    return (
        f'<span style="display:inline-block;padding:2px 8px;border-radius:10px;'
        f'background-color:{bg_color};color:{fg_color};font-size:12px;line-height:18px;'
        f'font-weight:bold;white-space:nowrap;">第 {int(rank)} 名</span>'
    )


def _render_hot_item_row(item: HotItem, is_last: bool) -> str:
    safe_aihot_url = sanitize_url(item.aihot_url)
    escaped_title = escape_html(item.title or "（无标题）")
    if safe_aihot_url:
        title_html = (
            f'<a href="{escape_html(safe_aihot_url)}" target="_blank" rel="noopener noreferrer" '
            f'style="color:#16324F;text-decoration:none;font-weight:bold;">{escaped_title}</a>'
        )
    else:
        title_html = f'<span style="color:#16324F;font-weight:bold;">{escaped_title}</span>'

    meta_parts: List[str] = []
    if item.sources:
        meta_parts.append(f"信源：{item.sources}")
    if item.latest_progress:
        meta_parts.append(f"最新进展 {item.latest_progress}")

    meta_html = ""
    if meta_parts:
        meta_html = (
            f'<div style="padding-top:4px;font-family:{FONT_STACK};'
            f'font-size:12px;line-height:19px;color:#6B7A8C;">'
            f'{escape_html(" · ".join(meta_parts))}</div>'
        )

    divider_style = "" if is_last else "border-bottom:1px solid #EDF0F4;"
    badge_html = _render_hot_rank_badge(item.rank)

    return (
        f'<tr><td style="padding:12px 0;{divider_style}">'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">'
        '<tr>'
        f'<td valign="top" style="width:72px;padding-right:10px;white-space:nowrap;font-family:{FONT_STACK};">{badge_html}</td>'
        f'<td valign="top" style="font-family:{FONT_STACK};font-size:14px;line-height:21px;color:#16324F;">'
        f'{title_html}{meta_html}'
        '</td>'
        '</tr></table>'
        '</td></tr>'
    )


def _render_section_wrapper(heading: str, accent_color: str, body_html: str, *, top_padding: int = 20) -> str:
    return (
        '  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">\n'
        f'  <tr><td style="padding:{top_padding}px 24px 0 24px;font-family:{FONT_STACK};">\n'
        '    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">\n'
        '    <tr>\n'
        f'      <td style="width:4px;background-color:{accent_color};font-size:0;line-height:0;">&nbsp;</td>\n'
        f'      <td style="padding:0 0 0 10px;font-size:15px;line-height:22px;font-weight:bold;color:#1B2430;">{escape_html(heading)}</td>\n'
        '    </tr>\n'
        '    </table>\n'
        '    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;margin-top:6px;">\n'
        '    <tr><td style="border-top:1px solid #E3E8EF;font-size:0;line-height:0;">&nbsp;</td></tr>\n'
        '    </table>\n'
        '    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">\n'
        f'    <tr><td style="padding:4px 0 0 0;">{body_html}</td></tr>\n'
        '    </table>\n'
        '  </td></tr>\n'
        '  </table>\n'
    )


def _render_latest_section(data: DigestData, *, dual_mode: bool) -> str:
    if data.degraded or not data.ok:
        body_html = _render_state_box(
            "过去 24 小时精选数据源暂时不可用（已安全降级）" if dual_mode else "AIHOT 数据源暂时不可用（已安全降级）",
            _sanitize_status_message(
                data.status_message,
                "本次拉取未能获取热点条目，请稍后重试或访问 aihot.news 查看。",
            ),
            is_error=True,
        )
        heading = "过去 24 小时精选（已降级）" if dual_mode else "运行状态说明"
        accent = "#C0392B"
    elif data.is_empty:
        body_html = _render_state_box(
            "过去 24 小时暂无新增热点条目",
            _sanitize_status_message(
                data.status_message,
                "AIHOT 当前时间窗口内暂无精选内容，次日 19:30 将继续为您推送。",
            ),
            is_error=False,
        )
        heading = "过去 24 小时精选" if dual_mode else "今日热点列表"
        accent = "#B26A00"
    else:
        cards = [
            _render_item_card(item, idx, idx == len(data.items))
            for idx, item in enumerate(data.items, start=1)
        ]
        body_html = (
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;">'
            + "".join(cards)
            + "</table>"
        )
        heading = f"过去 24 小时精选（共 {data.count} 条）" if dual_mode else f"精选热点（共 {data.count} 条）"
        accent = "#2F6FED"
    return _render_section_wrapper(heading, accent, body_html, top_padding=20)


def _render_hot_section(hot: HotDigestData) -> str:
    if hot.degraded or not hot.ok:
        body_html = _render_state_box(
            "当前热点 Top 10 数据源暂时不可用（已安全降级）",
            _sanitize_status_message(
                hot.status_message,
                "本次拉取未能获取当前热点榜单，请稍后重试或访问 aihot.news 查看。",
            ),
            is_error=True,
        )
        heading = "当前热点 Top 10（已降级）"
        accent = "#C0392B"
    elif hot.is_empty:
        body_html = _render_state_box(
            "当前热点榜单暂无条目",
            _sanitize_status_message(
                hot.status_message,
                "AIHOT 当前暂无聚合热点事件。",
            ),
            is_error=False,
        )
        heading = "当前热点 Top 10"
        accent = "#B26A00"
    else:
        rows = [
            _render_hot_item_row(item, idx == len(hot.items))
            for idx, item in enumerate(hot.items, start=1)
        ]
        body_html = (
            '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
            'style="border-collapse:collapse;">'
            + "".join(rows)
            + "</table>"
        )
        heading = f"当前热点 Top {hot.count}"
        accent = "#16324F"
    return _render_section_wrapper(heading, accent, body_html, top_padding=22)


def _render_mobile_share_banner(share_url: Optional[str]) -> str:
    """Render prominent mobile/WeChat share card for email editions only."""
    safe_url = sanitize_url(share_url)
    if not safe_url:
        return ""
    escaped_url = escape_html(safe_url)
    return (
        '  <!-- 手机微信查看 / 转发链接卡片 -->\n'
        '  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">\n'
        '  <tr><td style="padding:18px 24px 0 24px;">\n'
        '    <table width="100%" cellpadding="0" cellspacing="0" border="0" '
        'style="border-collapse:collapse;background-color:#EEF9F2;border:1px solid #C5E8D3;border-left:4px solid #1E8E5A;">\n'
        f'    <tr><td style="padding:12px 14px;font-family:{FONT_STACK};">\n'
        f'      <div style="font-size:13px;line-height:20px;font-weight:bold;color:#145A38;word-break:break-all;">'
        f'📱 手机微信查看 / 转发链接：{escaped_url}</div>\n'
        '      <div style="padding-top:8px;">\n'
        f'        <a href="{escaped_url}" target="_blank" rel="noopener noreferrer" '
        'style="display:inline-block;padding:6px 14px;border-radius:4px;background-color:#1E8E5A;'
        'color:#FFFFFF;font-size:13px;line-height:18px;font-weight:bold;text-decoration:none;">'
        '在手机 / 微信中打开网页版</a>\n'
        '      </div>\n'
        '    </td></tr>\n'
        '    </table>\n'
        '  </td></tr>\n'
        '  </table>\n'
    )


def render_digest_html(
    data: Union[DigestData, CombinedDigestData],
    report_date: Optional[date] = None,
    *,
    share_url: Optional[str] = None,
) -> str:
    """Render the complete email-safe HTML document for AIHOT daily digest."""
    target_date = report_date or data.fetched_at.date()
    report_date_str = format_report_date(target_date)
    generated_at_str = data.fetched_at.strftime("%Y-%m-%d %H:%M")

    if isinstance(data, CombinedDigestData):
        banner_text, banner_bg, banner_border, banner_color = _build_combined_overview_banner(data)
        sections_html = (
            "  <!-- 板块一：过去 24 小时精选 -->\n"
            + _render_latest_section(data.latest, dual_mode=True)
            + "  <!-- 板块二：当前热点 Top 10 -->\n"
            + _render_hot_section(data.hot)
        )
        footer_source_text = (
            "数据来源：AIHOT（aihot.news）过去 24 小时精选 &amp; 当前热点 Top 10 · 时间为北京时间（UTC+8）。"
            "安全提示：所有外部标题、摘要、信源与链接均已做严格 HTML 转义及协议校验，重要事实请点击原文核对。"
        )
    else:
        banner_text, banner_bg, banner_border, banner_color = _build_overview_banner(data)
        sections_html = "  <!-- 正文模块 -->\n" + _render_latest_section(data, dual_mode=False)
        footer_source_text = (
            "数据来源：AIHOT（aihot.news）过去 24 小时精选 · 时间为北京时间（UTC+8）。"
            "安全提示：所有外部标题、摘要与链接均已做严格 HTML 转义及协议校验，重要事实请点击原文核对。"
        )

    share_banner_html = _render_mobile_share_banner(share_url)
    page_title = f"AI 综合热点日报 · {report_date_str}"
    preheader = banner_text

    return (
        '<!DOCTYPE html>\n'
        '<html lang="zh-CN">\n'
        '<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="x-apple-disable-message-reformatting">\n'
        '<meta name="format-detection" content="telephone=no,address=no,email=no">\n'
        f'<title>{escape_html(page_title)}</title>\n'
        '</head>\n'
        '<body style="margin:0;padding:0;background-color:#EEF1F5;-webkit-text-size-adjust:100%;-ms-text-size-adjust:100%;">\n'
        f'<div style="display:none;max-height:0;overflow:hidden;opacity:0;color:#EEF1F5;font-size:1px;line-height:1px;">{escape_html(preheader)}</div>\n'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;background-color:#EEF1F5;">\n'
        '<tr><td align="center" style="padding:24px 12px;">\n'
        '<!--[if mso]><table width="640" cellpadding="0" cellspacing="0" border="0"><tr><td><![endif]-->\n'
        '<table width="100%" cellpadding="0" cellspacing="0" border="0" '
        'style="width:100%;max-width:640px;border-collapse:collapse;background-color:#FFFFFF;border:1px solid #E3E8EF;border-radius:6px;">\n'
        '<tr><td style="padding:0;">\n'
        '  <!-- 顶部标题栏 -->\n'
        '  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;background-color:#16324F;">\n'
        '  <tr>\n'
        f'    <td valign="bottom" style="padding:22px 20px 18px 20px;font-family:{FONT_STACK};">\n'
        '      <div style="font-size:12px;line-height:16px;letter-spacing:2px;color:#8FB2D9;">AIHOT DAILY DIGEST</div>\n'
        '      <div style="font-size:22px;line-height:30px;font-weight:bold;color:#FFFFFF;padding-top:6px;">AI 综合热点日报</div>\n'
        f'      <div style="font-size:13px;line-height:20px;color:#C9DCEF;padding-top:4px;">{escape_html(report_date_str)}</div>\n'
        '    </td>\n'
        f'    <td valign="bottom" align="right" style="padding:22px 20px 18px 8px;font-family:{FONT_STACK};font-size:12px;line-height:18px;color:#8FB2D9;white-space:nowrap;">生成时间<br>{escape_html(generated_at_str)}</td>\n'
        '  </tr>\n'
        '  </table>\n'
        f'{share_banner_html}'
        '  <!-- 概览横幅 -->\n'
        '  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">\n'
        '  <tr><td style="padding:18px 24px 0 24px;">\n'
        f'    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;background-color:{banner_bg};border-left:4px solid {banner_border};">\n'
        f'    <tr><td style="padding:12px 14px;font-family:{FONT_STACK};font-size:14px;line-height:22px;color:{banner_color};">{escape_html(banner_text)}</td></tr>\n'
        '    </table>\n'
        '  </td></tr>\n'
        '  </table>\n'
        f'{sections_html}'
        '  <!-- 页脚说明 -->\n'
        '  <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;">\n'
        f'  <tr><td style="padding:22px 24px 22px 24px;font-family:{FONT_STACK};">\n'
        '    <table width="100%" cellpadding="0" cellspacing="0" border="0" style="border-collapse:collapse;background-color:#F7F9FC;border:1px solid #E3E8EF;">\n'
        f'    <tr><td style="padding:12px 14px;font-size:12px;line-height:20px;color:#6B7A8C;">{footer_source_text}</td></tr>\n'
        '    </table>\n'
        '    <div style="font-size:12px;line-height:20px;color:#9AA6B4;padding-top:12px;text-align:center;">本日报由 AI 综合热点推送任务自动生成（零 LLM Token 消耗）· 每日 19:30 更新</div>\n'
        '  </td></tr>\n'
        '  </table>\n'
        '</td></tr>\n'
        '</table>\n'
        '<!--[if mso]></td></tr></table><![endif]-->\n'
        '</td></tr>\n'
        '</table>\n'
        '</body>\n'
        '</html>\n'
    )


def _append_latest_plain_lines(lines: List[str], data: DigestData) -> None:
    if data.degraded or not data.ok:
        msg = _sanitize_status_message(data.status_message, "AIHOT 数据源暂时不可用，已安全降级。")
        lines.append(f"[数据源降级] {msg}")
    elif data.is_empty:
        msg = _sanitize_status_message(data.status_message, "过去 24 小时 AIHOT 暂无新增热点条目。")
        lines.append(msg)
    else:
        lines.append(f"共收录 {data.count} 条过去 24 小时 AIHOT 精选热点：")
        lines.append("")
        for idx, item in enumerate(data.items, start=1):
            lines.append(f"{idx}. {item.title}")
            meta = " · ".join(
                p for p in (item.source, f"北京时间 {item.published_at}" if item.published_at else "", item.category) if p
            )
            if meta:
                lines.append(f"   {meta}")
            if item.summary:
                lines.append(f"   摘要：{item.summary}")
            if item.reason:
                lines.append(f"   推荐理由：{item.reason}")
            safe_aihot = sanitize_url(item.aihot_url)
            safe_orig = sanitize_url(item.original_url)
            if safe_aihot:
                lines.append(f"   AIHOT：{safe_aihot}")
            if safe_orig:
                lines.append(f"   原文：{safe_orig}")
            lines.append("")


def _append_hot_plain_lines(lines: List[str], hot: HotDigestData) -> None:
    if hot.degraded or not hot.ok:
        msg = _sanitize_status_message(hot.status_message, "AIHOT 当前热点榜单暂时不可用，已安全降级。")
        lines.append(f"[数据源降级] {msg}")
    elif hot.is_empty:
        msg = _sanitize_status_message(hot.status_message, "AIHOT 当前热点榜单暂无条目。")
        lines.append(msg)
    else:
        lines.append(f"当前热点 Top {hot.count}：")
        lines.append("")
        for item in hot.items:
            lines.append(f"第 {item.rank} 名：{item.title}")
            meta_parts: List[str] = []
            if item.sources:
                meta_parts.append(f"信源：{item.sources}")
            if item.latest_progress:
                meta_parts.append(f"最新进展 {item.latest_progress}")
            if meta_parts:
                lines.append(f"   {' · '.join(meta_parts)}")
            safe_aihot = sanitize_url(item.aihot_url)
            if safe_aihot:
                lines.append(f"   AIHOT：{safe_aihot}")
            lines.append("")


def build_plain_text_fallback(
    data: Union[DigestData, CombinedDigestData],
    report_date: Optional[date] = None,
    *,
    share_url: Optional[str] = None,
) -> str:
    """Build a readable UTF-8 plain-text fallback body for multipart email clients."""
    target_date = report_date or data.fetched_at.date()
    lines: List[str] = [
        f"AI 综合热点日报 · {format_report_date(target_date)}",
        f"生成时间：{data.fetched_at.strftime('%Y-%m-%d %H:%M')} (UTC+8)",
    ]
    safe_share_url = sanitize_url(share_url)
    if safe_share_url:
        lines.append(f"📱 手机微信查看 / 转发链接：{safe_share_url}")
    lines.append("")

    if isinstance(data, CombinedDigestData):
        lines.append("【板块一：过去 24 小时精选】")
        _append_latest_plain_lines(lines, data.latest)
        lines.append("")
        lines.append("【板块二：当前热点 Top 10】")
        _append_hot_plain_lines(lines, data.hot)
        lines.append("数据来源：AIHOT（aihot.news）过去 24 小时精选 & 当前热点 Top 10 · 重要事实请回原文核对。")
    else:
        _append_latest_plain_lines(lines, data)
        lines.append("数据来源：AIHOT（aihot.news）过去 24 小时精选 · 重要事实请回原文核对。")

    return "\n".join(lines)
