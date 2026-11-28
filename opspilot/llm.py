"""LLM access through OpenRouter, with a fallback model and validated output.

OpenRouter exposes an OpenAI-compatible API, so the app talks to it with
``ChatOpenAI`` from ``langchain-openai``. Two things happen here:

* ``OpenRouterLLM.generate`` asks the primary model for an answer that matches
  a Pydantic schema (structured output). If the call fails or times out it
  automatically tries the fallback model.
* ``generate_validated`` adds the agent-level rule "validate the output and
  retry once if it is invalid".

Agents depend only on the small ``StructuredLLM`` protocol, so tests can pass
a fake object and never touch the network.
"""

import logging
import re
from collections.abc import Callable
from typing import Protocol

from langchain_core.exceptions import OutputParserException
from langchain_openai import ChatOpenAI
from openai import LengthFinishReasonError
from pydantic import BaseModel, ValidationError

from opspilot.config import OPENROUTER_BASE_URL, Settings
from opspilot.errors import AgentError, InvalidOutputError, LLMUnavailableError
from opspilot.logging_setup import get_logger, log_event, log_failure

logger = get_logger(__name__)

REQUEST_TIMEOUT_SECONDS = 45.0
# The OpenAI client retries a failed request once, with exponential backoff.
MAX_RETRIES = 1
MAX_OUTPUT_TOKENS = 4096
# Extra request fields understood by OpenRouter.
OPENROUTER_OPTIONS = {
    "provider": {
        # Route only to providers that support everything we send, in particular
        # strict JSON-schema output.
        "require_parameters": True,
        # Log excerpts are sent to the model. Use only providers that do not
        # store prompts or train on them.
        "data_collection": "deny",
    },
    # Both models "think" before answering by default. A low effort keeps each
    # agent fast (about half the time in our measurements) with similar results.
    "reasoning": {"effort": "low"},
}
LLM_NOT_CONFIGURED = (
    "Live analysis is not configured. Use 'Replay saved run' to see a full example."
)
# Errors that mean "the model answered, but the answer is unusable": it does
# not fit the schema, it is not JSON, or it was cut off at the token limit.
INVALID_ANSWER_ERRORS = (ValidationError, OutputParserException, LengthFinishReasonError)
# What a field name of our own schemas looks like. Anything else in an error
# location could be text invented by the model and is not repeated.
_FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,40}")
_MAX_PROBLEMS_IN_FEEDBACK = 8


class StructuredLLM(Protocol):
    """Anything that can answer a prompt with an object of a given schema."""

    def generate[T: BaseModel](self, *, system: str, user: str, schema: type[T]) -> T:
        """Return an instance of ``schema`` built from the model's answer.

        Raises:
            InvalidOutputError: the answer did not match the schema.
            LLMUnavailableError: no model could be reached.
        """
        ...


class OpenRouterLLM:
    """The real LLM client: primary model first, fallback model on error or timeout."""

    def __init__(self, settings: Settings) -> None:
        """Create one client per configured model.

        Raises:
            LLMUnavailableError: the API key or the primary model is not configured.
        """
        if settings.openrouter_api_key is None or settings.openrouter_model is None:
            raise LLMUnavailableError(LLM_NOT_CONFIGURED)
        models = [settings.openrouter_model]
        if settings.openrouter_fallback_model:
            models.append(settings.openrouter_fallback_model)
        self._clients = [
            (model, self._build_client(model, settings.openrouter_api_key.get_secret_value()))
            for model in models
        ]

    @staticmethod
    def _build_client(model: str, api_key: str) -> ChatOpenAI:
        return ChatOpenAI(
            model=model,
            api_key=api_key,
            base_url=OPENROUTER_BASE_URL,
            timeout=REQUEST_TIMEOUT_SECONDS,
            max_retries=MAX_RETRIES,
            max_tokens=MAX_OUTPUT_TOKENS,
            # Use the classic Chat Completions API, the one OpenRouter is compatible with.
            use_responses_api=False,
            extra_body=OPENROUTER_OPTIONS,
        )

    def generate[T: BaseModel](self, *, system: str, user: str, schema: type[T]) -> T:
        """Ask the primary model, then the fallback model if the call fails.

        A call "fails" when the service cannot be reached, times out or answers
        with an error. An answer that arrives but does not fit the schema is a
        different case: it is reported as ``InvalidOutputError`` right away, so
        the agent can retry once and tell the model what was wrong.
        """
        messages = [("system", system), ("human", user)]
        for position, (model, client) in enumerate(self._clients):
            # json_schema + strict makes the provider enforce our schema while generating.
            runnable = client.with_structured_output(schema, method="json_schema", strict=True)
            try:
                answer = runnable.invoke(messages)
            except INVALID_ANSWER_ERRORS as error:
                # The answer is checked against the Pydantic model inside the call.
                raise InvalidOutputError(describe_schema_error(error)) from None
            except Exception as error:  # any other failure means "try the next model"
                log_failure(
                    logger,
                    "llm_call_failed",
                    error,
                    level=logging.WARNING,
                    model=model,
                    is_fallback=position > 0,
                )
                continue
            if answer is None:  # for example when the model refuses to answer
                raise InvalidOutputError("The answer was empty. Return the requested JSON.")
            log_event(logger, "llm_call_ok", model=model, is_fallback=position > 0)
            return answer
        raise LLMUnavailableError(
            "The AI service did not respond. Please try again in a moment, "
            "or use 'Replay saved run' to see a full example."
        )


def describe_schema_error(error: BaseException | None) -> str:
    """Say why an answer did not match the schema, without repeating the answer.

    The text is sent back to the model as feedback, outside the untrusted-data
    block. It must therefore not contain anything the model wrote, because
    that may be text copied from the log. Pydantic's own message includes the
    rejected value, so only the field names and the broken rules are used.
    """
    if isinstance(error, LengthFinishReasonError):
        return "The answer was too long and was cut off. Return a shorter answer."
    cause = error if isinstance(error, ValidationError) else getattr(error, "__cause__", None)
    if not isinstance(cause, ValidationError):
        return "The answer was not valid JSON for the required schema."
    problems = []
    for item in cause.errors(include_input=False)[:_MAX_PROBLEMS_IN_FEEDBACK]:
        location = ".".join(_safe_location_part(part) for part in item["loc"])
        problems.append(f"{location}: {item['msg']}")
    return "The answer did not match the required schema. " + "; ".join(problems)


def _safe_location_part(part: object) -> str:
    """Return one step of an error location (a field name or a list position)."""
    text = str(part)
    return text if isinstance(part, int) or _FIELD_NAME.fullmatch(text) else "(field)"


def generate_validated[T: BaseModel, R](
    llm: StructuredLLM,
    *,
    system: str,
    user: str,
    schema: type[T],
    validate: Callable[[T], R],
) -> R:
    """Get structured output from the LLM, validate it and retry once if invalid.

    Args:
        llm: the model client (real or fake).
        system: the system prompt (rules and role).
        user: the user prompt (the wrapped, untrusted data).
        schema: the Pydantic model the answer must match.
        validate: turns the raw answer into the final value. It must raise
            ``InvalidOutputError`` when the answer breaks a rule; the error
            message is sent back to the model for the retry.

    Raises:
        AgentError: the output was invalid twice.
        LLMUnavailableError: no model could be reached.
    """
    feedback = ""
    for attempt in (1, 2):
        try:
            answer = llm.generate(system=system, user=user + feedback, schema=schema)
            return validate(answer)
        except InvalidOutputError as error:
            log_event(logger, "llm_output_invalid", schema=schema.__name__, attempt=attempt)
            if attempt == 2:
                raise AgentError(
                    "The AI returned an answer that could not be validated. "
                    "Please run the analysis again."
                ) from error
            feedback = (
                "\n\nYour previous answer was rejected for this reason:\n"
                f"{error.user_message}\n"
                "Return a corrected answer that follows every rule."
            )
    raise AssertionError("unreachable")  # the loop always returns or raises
