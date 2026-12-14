#!/usr/bin/env python3
"""Cloud entrypoint for GitHub Actions daily AIHOT digest (0 LLM tokens).

Supports single-fetch two-phase execution:
  1) --generate: fetch once, write public HTML pages to --site-dir, save email snapshot JSON.
  2) --send-snapshot: send email from saved snapshot (--link-ready or --no-link fallback).
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import shutil
import sys
from typing import Mapping, Optional

SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from fetcher import TZ_CN, fetch_combined_digest  # noqa: E402
from mailer import (  # noqa: E402
    MailerError,
    load_cloud_smtp_config,
    send_html_email,
)
from renderer import (  # noqa: E402
    build_email_subject,
    build_plain_text_fallback,
    render_digest_html,
)

DEFAULT_PAGES_BASE_URL = "https://hhf4453.github.io/aihot-daily"
_DATE_HTML_RE = re.compile(r"^\d{4}-\d{2}-\d{2}\.html$")


def generate_site_and_snapshot(
    *,
    site_dir: Path,
    snapshot_file: Path,
    pages_base_url: str = DEFAULT_PAGES_BASE_URL,
    history_dir: Optional[Path] = None,
    now: Optional[datetime] = None,
) -> dict[str, str]:
    now_cn = (now or datetime.now(tz=TZ_CN)).astimezone(TZ_CN)
    target_date = now_cn.date()
    date_str = target_date.strftime("%Y-%m-%d")

    site_dir.mkdir(parents=True, exist_ok=True)
    # Preserve existing archived YYYY-MM-DD.html pages if present
    src_history = history_dir if history_dir is not None else REPO_ROOT
    if src_history.exists():
        for existing in src_history.iterdir():
            if existing.is_file() and _DATE_HTML_RE.match(existing.name):
                dest = site_dir / existing.name
                if existing.resolve() != dest.resolve():
                    shutil.copy2(existing, dest)

    digest_data = fetch_combined_digest(now=now_cn)

    # 1. Write clean public webpage (no self-referential share banner)
    page_html = render_digest_html(digest_data, report_date=target_date, share_url=None)
    (site_dir / f"{date_str}.html").write_text(page_html, encoding="utf-8")
    (site_dir / "index.html").write_text(page_html, encoding="utf-8")

    share_url = f"{pages_base_url.rstrip('/')}/{date_str}.html"
    subject = build_email_subject(digest_data, report_date=target_date)

    snapshot = {
        "date_str": date_str,
        "share_url": share_url,
        "subject": subject,
        "email_html_with_link": render_digest_html(digest_data, report_date=target_date, share_url=share_url),
        "email_plain_with_link": build_plain_text_fallback(digest_data, report_date=target_date, share_url=share_url),
        "email_html_no_link": page_html,
        "email_plain_no_link": build_plain_text_fallback(digest_data, report_date=target_date, share_url=None),
    }
    snapshot_file.parent.mkdir(parents=True, exist_ok=True)
    snapshot_file.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")

    print(
        f"[Cloud AIHOT] 日期：{date_str} | 精选：{digest_data.latest.count} 条 | "
        f"热点 Top 10：{digest_data.hot.count} 条"
    )
    print(f"[Cloud AIHOT] 已写入公开页面与邮件快照：{date_str}.html")
    return snapshot


def send_from_snapshot(
    *,
    snapshot_file: Path,
    link_ready: bool,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    data = json.loads(snapshot_file.read_text(encoding="utf-8"))
    subject = data["subject"]
    if link_ready:
        html_body = data["email_html_with_link"]
        plain_body = data["email_plain_with_link"]
    else:
        html_body = data["email_html_no_link"]
        plain_body = data["email_plain_no_link"]

    try:
        smtp_config = load_cloud_smtp_config(env=env)
        send_html_email(
            subject=subject,
            html_body=html_body,
            plain_body=plain_body,
            config=smtp_config,
            env=env,
        )
    except MailerError as exc:
        print(f"[Cloud AIHOT] 发信失败：{exc}", file=sys.stderr)
        return 1

    mode_label = "含已验证网页链接" if link_ready else "网页未就绪，已降级为无链接版"
    print(f"[Cloud AIHOT] 邮件发送成功（{mode_label}，收发地址已脱敏）。")
    return 0


def main(
    argv: Optional[list[str]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> int:
    parser = argparse.ArgumentParser(description="GitHub Actions cloud runner for AIHOT daily digest.")
    parser.add_argument("--generate", action="store_true", help="Fetch once, render site HTML and save snapshot.")
    parser.add_argument("--site-dir", default="_site", help="Output directory for GitHub Pages artifact.")
    parser.add_argument("--snapshot-file", default="_snapshot/digest_snapshot.json", help="Path to email snapshot JSON.")
    parser.add_argument("--send-snapshot", default="", help="Send email from an existing snapshot JSON file.")
    parser.add_argument("--link-ready", action="store_true", help="Include verified Pages link in email.")
    parser.add_argument("--pages-base-url", default=DEFAULT_PAGES_BASE_URL)
    args = parser.parse_args(argv)

    if args.generate:
        generate_site_and_snapshot(
            site_dir=Path(args.site_dir),
            snapshot_file=Path(args.snapshot_file),
            pages_base_url=args.pages_base_url,
        )
        return 0

    if args.send_snapshot:
        return send_from_snapshot(
            snapshot_file=Path(args.send_snapshot),
            link_ready=args.link_ready,
            env=env,
        )

    parser.print_help()
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
