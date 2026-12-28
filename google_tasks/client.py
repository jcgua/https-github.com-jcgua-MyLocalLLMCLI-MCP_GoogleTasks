"""Minimal bounded, read-only wrapper around the Google Tasks REST API."""

from datetime import date, datetime, time, timezone
import json
import re
from urllib.parse import quote

from .auth import ConnectorError, TokenStore, access_token


API_BASE = "https://tasks.googleapis.com/tasks/v1"
MAX_RESPONSE_BYTES = 512 * 1024
MAX_PAGE_SIZE = 10
DEFAULT_PAGE_SIZE = 5
MAX_PAGE_TOKEN = 1024
MAX_ID = 512
MAX_RESULT_BYTES = 3500


def _id(value: str) -> str:
    if (not isinstance(value, str) or not 0 < len(value) <= MAX_ID
            or value in {".", ".."} or any(c.isspace() or not c.isprintable() for c in value)
            or "/" in value or "\\" in value):
        raise ConnectorError("Invalid task or task-list identifier; use the ID returned by the API.")
    return quote(value, safe="")


def _page_params(page_size: int, page_token: str | None) -> dict:
    if type(page_size) is not int or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise ConnectorError(f"page_size must be between 1 and {MAX_PAGE_SIZE}.")
    result = {"maxResults": page_size}
    if page_token is not None:
        if (not isinstance(page_token, str) or not 0 < len(page_token) <= MAX_PAGE_TOKEN
                or not page_token.isprintable()):
            raise ConnectorError("Invalid page token; use next_page_token from the preceding page.")
        result["pageToken"] = page_token
    return result


def _date_bound(value: str, name: str, *, upper: bool, completion: bool) -> str:
    """Normalize date bounds to RFC 3339 UTC, without consulting Google."""
    try:
        if not isinstance(value, str) or len(value) > 32:
            raise ValueError
        if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
            day = date.fromisoformat(value)
            # Completion is an instant: dates refer to the server's local
            # calendar day. Due dates are calendar dates stored at UTC midnight.
            instant = datetime.combine(day, time.max if upper else time.min)
            instant = (instant.astimezone(timezone.utc) if completion else
                       instant.replace(tzinfo=timezone.utc))
        elif completion and re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                r"(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})", value):
            # Python normalizes some out-of-range offset minutes; reject them.
            if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
                raise ValueError
            instant = datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
        else:
            raise ValueError
        return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError):
        form = "YYYY-MM-DD or an RFC3339 timestamp with explicit timezone" if completion else "YYYY-MM-DD"
        raise ConnectorError(f"{name} must be a valid {form}.") from None


def _date_filters(completed_min, completed_max, due_min, due_max) -> dict:
    filters = {}
    for prefix, lower, upper, completion in (
            ("completed", completed_min, completed_max, True),
            ("due", due_min, due_max, False)):
        for suffix, value in (("Min", lower), ("Max", upper)):
            if value is not None:
                filters[prefix + suffix] = _date_bound(
                    value, f"{prefix}_{suffix.lower()}", upper=suffix == "Max",
                    completion=completion)
        # Both normalized values use UTC and the same fixed-width format.
        if (prefix + "Min" in filters and prefix + "Max" in filters and
                filters[prefix + "Min"] > filters[prefix + "Max"]):
            raise ConnectorError(f"{prefix}_min must not be later than {prefix}_max.")
    return filters


def _bounded_json(value: dict) -> str:
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if len(raw.encode("utf-8")) > MAX_RESULT_BYTES:
        raise ConnectorError("Result exceeds the context-safe size limit. Use a smaller page_size.")
    return raw


def _text(value, limit: int) -> tuple[str | None, bool]:
    if not isinstance(value, str):
        return None, False
    # JSON encoders preserve control characters as escaped data, not commands.
    return value[:limit], len(value) > limit


def _project(item: dict, *, task: bool, detail: bool = False) -> dict:
    if not isinstance(item, dict) or not isinstance(item.get("id"), str):
        raise ConnectorError("Google returned a malformed item.")
    _id(item["id"])  # Never truncate an identifier that the model needs to reuse.
    output = {"id": item["id"]}
    title, shortened = _text(item.get("title"), 300 if detail else 180)
    if title is not None:
        output["title"] = title
    if task:
        for key in ("status", "completed", "parent", "updated"):
            val = item.get(key)
            if isinstance(val, str):
                if key == "parent":
                    _id(val)
                elif len(val) > 128:
                    raise ConnectorError("Google returned a malformed task field.")
                output[key] = val
        if isinstance(item.get("due"), str):
            # Tasks due represents a calendar date, not a precise scheduled time.
            try:
                output["due_date"] = date.fromisoformat(item["due"][:10]).isoformat()
            except ValueError:
                raise ConnectorError("Google returned an invalid task due date.") from None
        if detail:
            notes, notes_shortened = _text(item.get("notes"), 1200)
            if notes is not None:
                output["notes"] = notes
                shortened |= notes_shortened
    if shortened:
        output["content_truncated"] = True
    return output


class GoogleTasksTransport:
    def __init__(self, store=None, *, token_provider=None, session_factory=None):
        self.store = store if store is not None else TokenStore()
        self.token_provider = token_provider if token_provider is not None else access_token
        self.session_factory = session_factory

    def get(self, path: str, params: dict) -> dict:
        # Path is constructed by the client, never provided as a full URL by a model.
        token = self.token_provider(self.store)
        try:
            factory = self.session_factory
            if factory is None:
                import requests
                factory = requests.Session
            with factory() as session:
                session.trust_env = False
                with session.get(API_BASE + path, params=params,
                                 headers={"Authorization": "Bearer " + token,
                                          "Accept": "application/json"},
                                 timeout=(5, 10), stream=True, allow_redirects=False) as response:
                    status = response.status_code
                    if status != 200:
                        messages = {
                            401: "Google OAuth authorization expired or was revoked. Reauthorize.",
                            403: "Google denied access. Check Tasks API enablement and OAuth permissions.",
                            404: "Task or task list not found.",
                            429: "Google Tasks rate limit reached. Try again later.",
                        }
                        raise ConnectorError(messages.get(status, f"Google Tasks request failed (HTTP {status})."))
                    data = bytearray()
                    for chunk in response.iter_content(chunk_size=8192):
                        data.extend(chunk)
                        if len(data) > MAX_RESPONSE_BYTES:
                            raise ConnectorError("Google Tasks response exceeds the allowed size.")
                    parsed = json.loads(data)
        except ConnectorError:
            raise
        except ImportError as exc:
            raise ConnectorError("Install requirements.txt in the server virtual environment.") from exc
        except Exception as exc:
            # Do not return URLs, raw responses, tokens or tracebacks to the LLM.
            raise ConnectorError("Google Tasks request failed or returned invalid JSON.") from exc
        if not isinstance(parsed, dict):
            raise ConnectorError("Google Tasks response must be a JSON object.")
        return parsed


class GoogleTasksClient:
    def __init__(self, transport=None):
        self.transport = transport if transport is not None else GoogleTasksTransport()

    def _page(self, data, *, task, page_size):
        items = data.get("items", [])
        if not isinstance(items, list) or len(items) > page_size:
            raise ConnectorError("Google returned an invalid page.")
        next_token = data.get("nextPageToken")
        if next_token == "":
            next_token = None
        if next_token is not None:
            _page_params(page_size, next_token)
        result = {"items": [_project(item, task=task) for item in items],
                  "next_page_token": next_token, "has_more": next_token is not None}
        _bounded_json(result)
        return result

    def list_tasklists(self, page_size=DEFAULT_PAGE_SIZE, page_token=None):
        params = _page_params(page_size, page_token)
        params["fields"] = "nextPageToken,items(id,title)"
        return self._page(self.transport.get("/users/@me/lists", params),
                          task=False, page_size=page_size)

    def list_tasks(self, list_id, page_size=DEFAULT_PAGE_SIZE, page_token=None,
                   include_completed=False, *, completed_min=None, completed_max=None,
                   due_min=None, due_max=None):
        params = _page_params(page_size, page_token)
        if type(include_completed) is not bool:
            raise ConnectorError("include_completed must be a boolean.")
        filters = _date_filters(completed_min, completed_max, due_min, due_max)
        # A completion-date query always includes completed (including hidden)
        # tasks, even if the caller leaves include_completed at its default.
        flag = "true" if include_completed or completed_min is not None or completed_max is not None else "false"
        params.update({"fields": "nextPageToken,items(id,title,status,due,completed,parent)",
                       "showCompleted": flag, "showHidden": flag,
                       "showDeleted": "false", "showAssigned": "false"})
        params.update(filters)
        return self._page(self.transport.get(f"/lists/{_id(list_id)}/tasks", params),
                          task=True, page_size=page_size)

    def get_task(self, list_id, task_id):
        params = {"fields": "id,title,notes,status,due,completed,parent,updated"}
        result = _project(self.transport.get(f"/lists/{_id(list_id)}/tasks/{_id(task_id)}", params),
                          task=True, detail=True)
        _bounded_json(result)
        return result
