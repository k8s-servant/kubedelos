"""SMTP sender built on smtplib with verified TLS.

One connection is opened on entering the sender and reused for a whole report round, so an unreachable server or a
refused login fails at open and the round stops; after a dropped connection the next send reconnects. Certificates are
always verified (no skip-verify option). The password is read from its SecretStr only at the login call and never
reaches an exception or a repr.
"""

from __future__ import annotations

import contextlib
import smtplib
import ssl
from email.message import EmailMessage
from types import TracebackType
from typing import Literal, Self

from pydantic import SecretStr

from kubedelos.config import Settings

Security = Literal["starttls", "tls", "none"]


class SmtpSecurityError(Exception):
    """STARTTLS was required but the server does not offer it; nothing was sent and no login was attempted."""


class SmtpSender:
    def __init__(
        self,
        host: str,
        port: int,
        security: Security,
        username: str | None,
        password: SecretStr | None,
        timeout_s: int,
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.security = security
        self.username = username
        self.timeout_s = timeout_s
        self._password = password
        self._ssl_context = ssl_context
        self._conn: smtplib.SMTP | None = None

    def __repr__(self) -> str:
        return f"SmtpSender(host={self.host!r}, port={self.port!r}, security={self.security!r})"

    def __enter__(self) -> Self:
        if self._conn is None:
            self._conn = self._connect()
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()

    def close(self) -> None:
        conn, self._conn = self._conn, None
        if conn is None:
            return
        with contextlib.suppress(smtplib.SMTPException, OSError):
            conn.quit()

    def _connect(self) -> smtplib.SMTP:
        context = self._ssl_context or ssl.create_default_context()
        if self.security == "tls":
            conn: smtplib.SMTP = smtplib.SMTP_SSL(self.host, self.port, timeout=self.timeout_s, context=context)
        else:
            conn = smtplib.SMTP(self.host, self.port, timeout=self.timeout_s)
        try:
            if self.security == "starttls":
                conn.ehlo()
                if not conn.has_extn("starttls"):
                    raise SmtpSecurityError("the server does not offer STARTTLS")
                conn.starttls(context=context)
                conn.ehlo()
            if self.security != "none" and self.username and self._password is not None:
                conn.login(self.username, self._password.get_secret_value())
        except BaseException:
            with contextlib.suppress(OSError):
                conn.close()
            raise
        return conn

    def send(self, message: EmailMessage) -> None:
        if self._conn is None:
            self._conn = self._connect()
        try:
            self._conn.send_message(message)
        except OSError as exc:
            if isinstance(exc, smtplib.SMTPException) and not isinstance(exc, smtplib.SMTPServerDisconnected):
                raise  # the server answered about this message; the connection is fine
            conn, self._conn = self._conn, None
            with contextlib.suppress(OSError):
                conn.close()
            raise


def from_settings(settings: Settings) -> SmtpSender:
    if not settings.smtp_host:
        raise ValueError("smtp_host is not set")
    return SmtpSender(
        settings.smtp_host,
        settings.smtp_port,
        settings.smtp_security,
        settings.smtp_username,
        settings.smtp_password,
        settings.smtp_timeout_s,
    )
