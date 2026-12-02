"""Tests for the SMTP sender: delivery, verified TLS, connection reuse and password hygiene."""

from __future__ import annotations

import smtplib
import socket
import ssl
from email.message import EmailMessage

import pytest
import trustme
from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult
from pydantic import SecretStr

from kubedelos.config import Settings
from kubedelos.notify.smtp import SmtpSecurityError, SmtpSender, from_settings

PASSWORD = "s3cret-pass"


class Recorder:
    def __init__(self) -> None:
        self.refuse: set[str] = set()
        self.envelopes: list = []
        self.sessions: set[int] = set()
        self.auth_calls = 0
        self.expected = PASSWORD

    async def handle_RCPT(self, server, session, envelope, address, rcpt_options):
        if address in self.refuse:
            return "550 no such user"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        self.envelopes.append(envelope)
        self.sessions.add(id(session))
        return "250 OK"

    def authenticate(self, server, session, envelope, mechanism, auth_data):
        self.auth_calls += 1
        ok = getattr(auth_data, "password", b"") == self.expected.encode()
        return AuthResult(success=ok, handled=ok)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def ca():
    return trustme.CA()


@pytest.fixture
def server_ctx(ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ca.issue_cert("127.0.0.1", "localhost").configure_cert(ctx)
    return ctx


@pytest.fixture
def client_ctx(ca):
    ctx = ssl.create_default_context()
    ca.configure_trust(ctx)
    return ctx


@pytest.fixture
def recorder():
    return Recorder()


@pytest.fixture
def start(recorder):
    controllers: list[Controller] = []

    def _start(**kwargs) -> int:
        port = _free_port()
        controller = Controller(recorder, hostname="127.0.0.1", port=port, **kwargs)
        controller.start()
        controllers.append(controller)
        return port

    yield _start
    for controller in controllers:
        controller.stop()


def _mail() -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = "kubedelos@example.com"
    msg["To"] = "owner@example.com"
    msg["Subject"] = "report"
    msg.set_content("hello")
    return msg


def _sender(port, security, ctx=None, username=None, password=None) -> SmtpSender:
    secret = SecretStr(password) if password else None
    return SmtpSender("127.0.0.1", port, security, username, secret, 5, ssl_context=ctx)


def _auth_server(start, recorder, server_ctx) -> int:
    return start(
        tls_context=server_ctx,
        require_starttls=True,
        authenticator=recorder.authenticate,
        auth_required=True,
        auth_require_tls=True,
    )


def test_plain_send_delivers(start, recorder):
    port = start()
    with _sender(port, "none") as sender:
        sender.send(_mail())
    assert len(recorder.envelopes) == 1
    assert recorder.envelopes[0].rcpt_tos == ["owner@example.com"]


def test_starttls_with_login_delivers(start, recorder, server_ctx, client_ctx):
    port = _auth_server(start, recorder, server_ctx)
    with _sender(port, "starttls", client_ctx, "user", PASSWORD) as sender:
        sender.send(_mail())
    assert len(recorder.envelopes) == 1
    assert recorder.auth_calls == 1


def test_tls_delivers(start, recorder, server_ctx, client_ctx):
    port = start(ssl_context=server_ctx)
    with _sender(port, "tls", client_ctx) as sender:
        sender.send(_mail())
    assert len(recorder.envelopes) == 1


def test_untrusted_certificate_fails(start, server_ctx):
    port = start(ssl_context=server_ctx)
    with pytest.raises(ssl.SSLCertVerificationError), _sender(port, "tls") as sender:
        sender.send(_mail())


def test_starttls_missing_refuses_before_login(start, recorder):
    port = start(authenticator=recorder.authenticate)
    with pytest.raises(SmtpSecurityError), _sender(port, "starttls", None, "user", PASSWORD) as sender:
        sender.send(_mail())
    assert recorder.auth_calls == 0


def test_entering_connects_so_an_unreachable_server_fails_at_open():
    sender = _sender(_free_port(), "none")
    with pytest.raises(ConnectionRefusedError), sender:
        pass


def test_one_connection_for_many_sends(start, recorder):
    port = start()
    with _sender(port, "none") as sender:
        for _ in range(3):
            sender.send(_mail())
    assert len(recorder.envelopes) == 3
    assert len(recorder.sessions) == 1


def test_reconnects_after_disconnect(monkeypatch):
    created: list = []

    class FakeSMTP:
        def __init__(self, host, port, timeout=None):
            self.first = not created
            self.sent = 0
            created.append(self)

        def ehlo(self):
            return (250, b"")

        def send_message(self, msg):
            if self.first:
                raise smtplib.SMTPServerDisconnected("gone")
            self.sent += 1

        def quit(self):
            return (221, b"")

        def close(self):
            pass

    monkeypatch.setattr(smtplib, "SMTP", FakeSMTP)
    with SmtpSender("mail.example.com", 25, "none", None, None, 5) as sender:
        with pytest.raises(smtplib.SMTPServerDisconnected):
            sender.send(_mail())
        sender.send(_mail())
    assert len(created) == 2
    assert created[1].sent == 1


def test_password_not_in_auth_error(start, recorder, server_ctx, client_ctx):
    port = _auth_server(start, recorder, server_ctx)
    wrong = "wrong-s3cret-pass"
    sender = _sender(port, "starttls", client_ctx, "user", wrong)
    with pytest.raises(smtplib.SMTPAuthenticationError) as info, sender:
        sender.send(_mail())
    assert wrong not in str(info.value) and wrong not in repr(info.value)
    assert wrong not in repr(sender) and wrong not in str(sender)


def test_from_settings_maps_fields():
    settings = Settings(
        smtp_host="mail.example.com",
        smtp_port=2525,
        smtp_security="tls",
        smtp_username="user",
        smtp_password="pw",
        smtp_from_address="kubedelos@example.com",
        smtp_timeout_s=7,
    )
    sender = from_settings(settings)
    assert (sender.host, sender.port, sender.security, sender.timeout_s) == ("mail.example.com", 2525, "tls", 7)


def _mail_to(address: str) -> EmailMessage:
    msg = _mail()
    del msg["To"]
    msg["To"] = address
    return msg


def test_refused_recipients_keep_the_connection(start, recorder, monkeypatch):
    connects = []
    original = SmtpSender._connect

    def counting(self):
        connects.append(1)
        return original(self)

    monkeypatch.setattr(SmtpSender, "_connect", counting)
    recorder.refuse = {"bad1@example.com", "bad2@example.com"}
    port = start()
    with _sender(port, "none") as sender:
        for address in ("bad1@example.com", "bad2@example.com"):
            with pytest.raises(smtplib.SMTPRecipientsRefused):
                sender.send(_mail_to(address))
        sender.send(_mail_to("good@example.com"))
    assert len(connects) == 1
    assert len(recorder.envelopes) == 1
