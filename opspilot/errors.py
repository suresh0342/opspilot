"""The app's own exception types.

Every exception carries a ``user_message`` that is safe to show in the UI:
plain language, no stack trace, no secrets and no raw technical details.
"""


class OpsPilotError(Exception):
    """Base class for all errors raised on purpose by OpsPilot."""

    def __init__(self, user_message: str) -> None:
        """Store the friendly message that may be shown to the user."""
        super().__init__(user_message)
        self.user_message = user_message


class LLMUnavailableError(OpsPilotError):
    """Neither the primary nor the fallback model answered."""


class InvalidOutputError(OpsPilotError):
    """An agent's output broke a validation rule.

    The message describes the broken rule. It is sent back to the LLM as
    feedback for the single retry, so it must not contain secrets.
    """


class AgentError(OpsPilotError):
    """An agent could not finish its work (for example invalid output twice)."""


class UploadError(OpsPilotError):
    """A log file was rejected (size, extension, encoding or an unknown format)."""


class ExternalCallError(OpsPilotError):
    """A call to an external service (Slack or JIRA) failed after the retry."""
