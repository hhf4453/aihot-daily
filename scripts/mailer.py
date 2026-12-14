"""QQ Mail SMTP SSL sender for GitHub Actions cloud digest (stdlib only, no hardcoded emails/secrets)."""

from __future__ import annotations

from dataclasses import dataclass
from email.header import Header
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email.utils import formataddr, formatdate, make_msgid
import os
import smtplib
import ssl
from typing import Callable, Mapping, Optional

DEFAULT_SMTP_HOST = "smtp.qq.com"
DEFAULT_SMTP_PORT = 465
AUTH_CODE_ENV_VAR = "DAILY_REPORT_SMTP_AUTH_CODE"
SENDER_ENV_VAR = "DAILY_REPORT_SENDER"
RECIPIENT_ENV_VAR = "DAILY_REPORT_RECIPIENT"
DEFAULT_SMTP_TIMEOUT = 30


class MailerError(RuntimeError):
    """Raised when SMTP configuration is missing or email delivery fails."""


@dataclass(frozen=True)
class SmtpConfig:
    host: str = DEFAULT_SMTP_HOST
    port: int = DEFAULT_SMTP_PORT
    sender: str = ""
    recipient: str = ""
    auth_code_env: str = AUTH_CODE_ENV_VAR
    timeout: int = DEFAULT_SMTP_TIMEOUT


def load_cloud_smtp_config(
    env: Optional[Mapping[str, str]] = None,
) -> SmtpConfig:
    """Load sender and recipient from environment variables without hardcoding addresses."""
    env_map = os.environ if env is None else env
    sender = (env_map.get(SENDER_ENV_VAR) or "").strip()
    recipient = (env_map.get(RECIPIENT_ENV_VAR) or "").strip()
    if not sender or not recipient:
        raise MailerError(
            f"缺少收发邮箱环境变量（{SENDER_ENV_VAR} / {RECIPIENT_ENV_VAR}），无法发送邮件。"
        )
    return SmtpConfig(sender=sender, recipient=recipient)


def get_smtp_auth_code(
    env_var: str = AUTH_CODE_ENV_VAR,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    env_map = os.environ if env is None else env
    code = (env_map.get(env_var) or "").strip()
    if code:
        return code
    raise MailerError(f"未检测到 QQ 邮箱 SMTP 授权码环境变量 {env_var}，无法发送邮件。")


def build_email_message(
    *,
    subject: str,
    html_body: str,
    plain_body: str,
    sender: str,
    recipient: str,
) -> MIMEMultipart:
    msg = MIMEMultipart("alternative")
    msg["Subject"] = str(Header(subject, "utf-8"))
    msg["From"] = formataddr((str(Header("AI 综合热点日报", "utf-8")), sender))
    msg["To"] = recipient
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid(domain="aihot-daily.local")

    msg.attach(MIMEText(plain_body, "plain", "utf-8"))
    msg.attach(MIMEText(html_body, "html", "utf-8"))
    return msg


def send_html_email(
    *,
    subject: str,
    html_body: str,
    plain_body: str,
    config: SmtpConfig,
    auth_code: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    smtp_factory: Optional[Callable[..., smtplib.SMTP_SSL]] = None,
) -> None:
    if not config.sender or not config.recipient:
        raise MailerError("SMTP 配置缺少发件人或收件人地址。")

    resolved_code = (
        auth_code.strip()
        if auth_code is not None
        else get_smtp_auth_code(config.auth_code_env, env=env)
    )
    if not resolved_code:
        raise MailerError(f"未检测到 QQ 邮箱 SMTP 授权码环境变量 {config.auth_code_env}。")

    msg = build_email_message(
        subject=subject,
        html_body=html_body,
        plain_body=plain_body,
        sender=config.sender,
        recipient=config.recipient,
    )

    factory = smtp_factory or smtplib.SMTP_SSL
    ssl_context = ssl.create_default_context()

    try:
        with factory(config.host, config.port, timeout=config.timeout, context=ssl_context) as server:
            server.login(config.sender, resolved_code)
            server.sendmail(config.sender, [config.recipient], msg.as_string())
    except smtplib.SMTPAuthenticationError as exc:
        raise MailerError("SMTP 认证失败，请检查发件邮箱与授权码 Secret 是否正确。") from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise MailerError(f"SMTP 发信失败（{type(exc).__name__}）。") from exc
