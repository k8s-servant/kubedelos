"""The Sender protocol, so report rounds can be tested with a fake and other transports can be added later."""

from __future__ import annotations

from email.message import EmailMessage
from typing import Protocol


class Sender(Protocol):
    """Delivers one finished email message; raises on failure."""

    def send(self, message: EmailMessage) -> None:
        """Send ``message``; raise when it could not be delivered."""
