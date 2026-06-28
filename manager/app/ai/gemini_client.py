"""Thin wrapper around the Gemini API for structured threat analysis."""

import time

from flask import current_app
from google import genai
from google.genai import types

_MAX_RETRIES = 3
_RETRY_DELAY_SECONDS = 2


class GeminiClientError(Exception):
    """Raised when the Gemini API cannot be reached or returns an error."""


def call_gemini(prompt):
    api_key = current_app.config.get("GEMINI_API_KEY")
    if not api_key:
        raise GeminiClientError("GEMINI_API_KEY is not configured")

    client = genai.Client(api_key=api_key)
    model = current_app.config.get("GEMINI_MODEL", "gemini-2.5-flash")

    last_exc = None
    for attempt in range(1, _MAX_RETRIES + 1):
        try:
            response = client.models.generate_content(
                model=model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0,
                ),
            )
            if not response.text:
                raise GeminiClientError("Gemini API returned an empty response")
            return response.text
        except GeminiClientError:
            raise
        except Exception as exc:
            last_exc = exc
            if attempt < _MAX_RETRIES:
                current_app.logger.warning(
                    "Gemini attempt %d/%d failed (%s), retrying in %ds…",
                    attempt, _MAX_RETRIES, exc, _RETRY_DELAY_SECONDS,
                )
                time.sleep(_RETRY_DELAY_SECONDS * attempt)

    raise GeminiClientError(f"Gemini API call failed after {_MAX_RETRIES} attempts: {last_exc}") from last_exc
