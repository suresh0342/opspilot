"""Test doubles that stand in for external services."""

from pydantic import BaseModel, ValidationError

from opspilot.errors import InvalidOutputError
from opspilot.llm import describe_schema_error


class FakeLLM:
    """A scripted stand-in for the real LLM client.

    Give it the answers it should return, in order. An answer can be:

    * a Pydantic object    -> returned as is,
    * a ``dict``           -> validated against the requested schema, like the
      real client does (a bad dict raises ``InvalidOutputError``),
    * an ``Exception``     -> raised.

    Every call is recorded in ``calls`` so tests can inspect the prompts.
    """

    def __init__(self, *answers: object) -> None:
        self.answers = list(answers)
        self.calls: list[dict] = []

    def generate[T: BaseModel](self, *, system: str, user: str, schema: type[T]) -> T:
        self.calls.append({"system": system, "user": user, "schema": schema})
        if not self.answers:
            raise AssertionError("FakeLLM was called more often than it has answers")
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        if isinstance(answer, dict):
            try:
                return schema.model_validate(answer)
            except ValidationError as error:
                raise InvalidOutputError(describe_schema_error(error)) from error
        return answer
