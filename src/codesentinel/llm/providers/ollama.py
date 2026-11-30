import json
from typing import TextIO

import httpx
from pydantic import BaseModel, ValidationError

from codesentinel.core.exceptions import CodeSentinelError


class ReviewModelError(CodeSentinelError):
    """The review model could not return the requested response."""


class _Message(BaseModel):
    content: str


class _Response(BaseModel):
    message: _Message
    done: bool
    done_reason: str | None = None


def request_review(
    client: httpx.Client,
    model: str,
    system: str,
    payload: str,
    schema: dict[str, object],
    *,
    trace: TextIO | None = None,
) -> str:
    request = {
        "model": model,
        "stream": False,
        "format": schema,
        "options": {"temperature": 0},
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": payload},
        ],
    }
    if trace is not None:
        print(json.dumps({"event": "request", "body": request}), file=trace, flush=True)
    try:
        response = client.post("http://127.0.0.1:11434/api/chat", json=request)
        if trace is not None:
            print(
                json.dumps(
                    {
                        "event": "response",
                        "status_code": response.status_code,
                        "body": response.text,
                    }
                ),
                file=trace,
                flush=True,
            )
        response.raise_for_status()
        result = _Response.model_validate_json(response.content)
    except httpx.HTTPStatusError as exc:
        raise ReviewModelError(f"Ollama returned HTTP {exc.response.status_code}.") from None
    except httpx.RequestError:
        if trace is not None:
            print(
                json.dumps(
                    {
                        "event": "transport_error",
                        "message": "No HTTP response received.",
                    }
                ),
                file=trace,
                flush=True,
            )
        raise ReviewModelError("Could not reach local Ollama or the request timed out.") from None
    except ValidationError:
        raise ReviewModelError("Ollama returned an invalid response.") from None
    if not result.done or result.done_reason == "length":
        raise ReviewModelError("Ollama did not finish generating a review.")
    return result.message.content
