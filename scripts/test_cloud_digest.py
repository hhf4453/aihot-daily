"""Unit tests for cloud digest runner and mailer privacy/signature contracts."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
import smtplib
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import mailer  # noqa: E402
import run_cloud_digest  # noqa: E402
from fetcher import CombinedDigestData, DigestData, DigestItem, HotDigestData, HotItem, TZ_CN  # noqa: E402


def _sample_combined() -> CombinedDigestData:
    now = datetime(2026, 12, 14, 19, 30, tzinfo=TZ_CN)
    return CombinedDigestData(
        fetched_at=now,
        latest=DigestData(
            fetched_at=now,
            items=[DigestItem(index=1, title="Test Item", aihot_url="https://aihot.news/items/1", summary="Summary")],
            ok=True,
        ),
        hot=HotDigestData(
            fetched_at=now,
            items=[HotItem(rank=1, title="Hot 1", aihot_url="https://aihot.news/items/h1", sources="Src")],
            ok=True,
        ),
    )


class TestCloudDigest(unittest.TestCase):
    def test_generate_and_send_with_link_ready_and_fallback_no_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            site_dir = tmp_path / "_site"
            snap_file = tmp_path / "snap.json"
            env = {
                "DAILY_REPORT_SENDER": "sender@example.com",
                "DAILY_REPORT_RECIPIENT": "rcpt@example.com",
                "DAILY_REPORT_SMTP_AUTH_CODE": "FAKE_CODE_123456",
            }
            with patch.object(run_cloud_digest, "fetch_combined_digest", return_value=_sample_combined()) as mock_fetch:
                rc_gen = run_cloud_digest.main(
                    ["--generate", "--site-dir", str(site_dir), "--snapshot-file", str(snap_file)]
                )
                self.assertEqual(rc_gen, 0)
                self.assertEqual(mock_fetch.call_count, 1)
                self.assertTrue((site_dir / "index.html").exists())
                self.assertTrue(snap_file.exists())

            with patch.object(run_cloud_digest, "send_html_email", autospec=True) as mock_send:
                rc_ok = run_cloud_digest.main(
                    ["--send-snapshot", str(snap_file), "--link-ready"],
                    env=env,
                )
                self.assertEqual(rc_ok, 0)
                self.assertEqual(mock_send.call_count, 1)
                kwargs = mock_send.call_args.kwargs
                self.assertIsInstance(kwargs["config"], mailer.SmtpConfig)
                self.assertIn("https://hhf4453.github.io/aihot-daily/", kwargs["html_body"])

            with patch.object(run_cloud_digest, "send_html_email", autospec=True) as mock_send_no_link:
                rc_fb = run_cloud_digest.main(
                    ["--send-snapshot", str(snap_file)],
                    env=env,
                )
                self.assertEqual(rc_fb, 0)
                self.assertEqual(mock_send_no_link.call_count, 1)
                self.assertNotIn("手机微信查看", mock_send_no_link.call_args.kwargs["html_body"])

    def test_missing_sender_or_recipient_returns_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            snap_file = tmp_path / "snap.json"
            with patch.object(run_cloud_digest, "fetch_combined_digest", return_value=_sample_combined()):
                run_cloud_digest.generate_site_and_snapshot(
                    site_dir=tmp_path / "_site",
                    snapshot_file=snap_file,
                    history_dir=tmp_path / "empty_hist",
                )
            rc = run_cloud_digest.main(
                ["--send-snapshot", str(snap_file), "--link-ready"],
                env={"DAILY_REPORT_SMTP_AUTH_CODE": "X"},
            )
            self.assertEqual(rc, 1)

    def test_auth_failure_returns_nonzero_without_leaking_email(self) -> None:
        class FailingSmtp:
            def __init__(self, *a, **kw):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def login(self, user, pw):
                raise smtplib.SMTPAuthenticationError(535, b"auth failed")

        cfg = mailer.SmtpConfig(sender="secret_sender@example.com", recipient="secret_rcpt@example.com")
        with self.assertRaises(mailer.MailerError) as ctx:
            mailer.send_html_email(
                subject="Subj",
                html_body="<p>hi</p>",
                plain_body="hi",
                config=cfg,
                auth_code="FAKE_SECRET",
                smtp_factory=FailingSmtp,
            )
        self.assertNotIn("secret_sender@example.com", str(ctx.exception))
        self.assertNotIn("FAKE_SECRET", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
