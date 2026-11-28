"""Tests for the LLM client: fallback model and the validate-and-retry rule."""

import pytest
from pydantic import BaseModel

from opspilot import llm as llm_module
from opspilot.errors import AgentError, InvalidOutputError, LLMUnavailableError
from opspilot.llm import OpenRouterLLM, generate_validated
from tests.factories import make_settings
from tests.fakes import FakeLLM


class Answer(BaseModel):
    value: int


class FakeChatClient:
    """Stands in for ChatOpenAI: returns a scripted result or raises."""

    def __init__(self, model: str, outcome: object, calls: list[str]) -> None:
        self.model = model
        self.outcome = outcome
        self.calls = calls
        self.structured_kwargs: dict = {}

    def with_structured_output(self, schema, **kwargs):
        self.structured_kwargs = kwargs
        return self

    def invoke(self, messages):
        self.calls.append(self.model)
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


def _client_with(monkeypatch, outcomes: dict[str, object]) -> tuple[OpenRouterLLM, list[str], dict]:
    """Build an OpenRouterLLM whose two models behave as scripted in ``outcomes``."""
    calls: list[str] = []
    created: dict[str, FakeChatClient] = {}

    def fake_build(model: str, api_key: str) -> FakeChatClient:
        created[model] = FakeChatClient(model, outcomes[model], calls)
        return created[model]

    monkeypatch.setattr(OpenRouterLLM, "_build_client", staticmethod(fake_build))
    return OpenRouterLLM(make_settings()), calls, created


PRIMARY = "test-provider/primary-model"
FALLBACK = "other-provider/fallback-model"
GOOD = {"parsed": Answer(value=7), "parsing_error": None, "raw": None}


def test_primary_model_answers_and_fallback_is_not_used(monkeypatch):
    client, calls, created = _client_with(monkeypatch, {PRIMARY: GOOD, FALLBACK: GOOD})
    assert client.generate(system="s", user="u", schema=Answer) == Answer(value=7)
    assert calls == [PRIMARY]
    # Strict JSON-schema output is requested from the provider.
    assert created[PRIMARY].structured_kwargs == {
        "method": "json_schema",
        "strict": True,
        "include_raw": True,
    }


def test_fallback_model_is_used_when_the_primary_fails(monkeypatch):
    outcomes = {PRIMARY: TimeoutError("timed out"), FALLBACK: GOOD}
    client, calls, _ = _client_with(monkeypatch, outcomes)
    assert client.generate(system="s", user="u", schema=Answer) == Answer(value=7)
    assert calls == [PRIMARY, FALLBACK]


def test_both_models_failing_gives_a_friendly_error(monkeypatch):
    outcomes = {PRIMARY: RuntimeError("boom sk-or-secret"), FALLBACK: ConnectionError("down")}
    client, calls, _ = _client_with(monkeypatch, outcomes)
    with pytest.raises(LLMUnavailableError) as raised:
        client.generate(system="s", user="u", schema=Answer)
    assert calls == [PRIMARY, FALLBACK]
    assert "boom" not in raised.value.user_message  # no raw error text for the user
    assert "Replay saved run" in raised.value.user_message


def test_output_that_does_not_match_the_schema_is_reported_as_invalid(monkeypatch):
    bad = {"parsed": None, "parsing_error": ValueError("value is not an integer"), "raw": None}
    client, calls, _ = _client_with(monkeypatch, {PRIMARY: bad, FALLBACK: GOOD})
    with pytest.raises(InvalidOutputError, match="value is not an integer"):
        client.generate(system="s", user="u", schema=Answer)
    assert calls == [PRIMARY]  # invalid output is retried by the agent, not by the fallback


def test_missing_api_key_or_model_is_a_friendly_error():
    for missing in ("OPENROUTER_API_KEY", "OPENROUTER_MODEL"):
        with pytest.raises(LLMUnavailableError, match="not configured"):
            OpenRouterLLM(make_settings(**{missing: None}))


def test_only_the_primary_is_used_when_no_fallback_is_configured(monkeypatch):
    calls: list[str] = []
    monkeypatch.setattr(
        OpenRouterLLM,
        "_build_client",
        staticmethod(lambda model, api_key: FakeChatClient(model, RuntimeError("x"), calls)),
    )
    client = OpenRouterLLM(make_settings(OPENROUTER_FALLBACK_MODEL=None))
    with pytest.raises(LLMUnavailableError):
        client.generate(system="s", user="u", schema=Answer)
    assert calls == [PRIMARY]


def test_real_client_is_built_for_openrouter_with_timeout_and_retry():
    client = OpenRouterLLM._build_client("test-provider/primary-model", "test-openrouter-key")
    assert str(client.openai_api_base) == "https://openrouter.ai/api/v1"
    assert client.request_timeout == llm_module.REQUEST_TIMEOUT_SECONDS
    assert client.max_retries == llm_module.MAX_RETRIES == 1
    assert client.extra_body == {"provider": {"require_parameters": True}}
    assert "test-openrouter-key" not in repr(client)  # the key is not shown when printed


# --- generate_validated: validate the output, retry once ---------------------


def _must_be_positive(answer: Answer) -> int:
    if answer.value <= 0:
        raise InvalidOutputError("value must be positive")
    return answer.value


def test_valid_output_is_returned_without_a_retry():
    fake = FakeLLM(Answer(value=3))
    result = generate_validated(
        fake, system="s", user="u", schema=Answer, validate=_must_be_positive
    )
    assert result == 3
    assert len(fake.calls) == 1


def test_invalid_output_is_retried_once_with_feedback():
    fake = FakeLLM(Answer(value=-1), Answer(value=5))
    result = generate_validated(
        fake, system="s", user="u", schema=Answer, validate=_must_be_positive
    )
    assert result == 5
    assert len(fake.calls) == 2
    assert fake.calls[0]["user"] == "u"
    assert fake.calls[1]["user"].startswith("u")
    assert "value must be positive" in fake.calls[1]["user"]  # the model is told what was wrong
    assert fake.calls[1]["system"] == "s"


def test_schema_mismatch_is_also_retried():
    fake = FakeLLM({"value": "not a number"}, {"value": 9})
    result = generate_validated(
        fake, system="s", user="u", schema=Answer, validate=_must_be_positive
    )
    assert result == 9


def test_two_invalid_outputs_raise_a_friendly_agent_error():
    fake = FakeLLM(Answer(value=-1), Answer(value=-2))
    with pytest.raises(AgentError, match="could not be validated") as raised:
        generate_validated(fake, system="s", user="u", schema=Answer, validate=_must_be_positive)
    assert len(fake.calls) == 2  # exactly one retry, never more
    assert isinstance(raised.value.__cause__, InvalidOutputError)


def test_unavailable_llm_is_not_retried_here():
    fake = FakeLLM(LLMUnavailableError("down"))
    with pytest.raises(LLMUnavailableError):
        generate_validated(fake, system="s", user="u", schema=Answer, validate=_must_be_positive)
    assert len(fake.calls) == 1
