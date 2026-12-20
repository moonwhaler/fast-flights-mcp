"""Per-user tool permissions, quota charging and activity logging for MCP requests."""

from __future__ import annotations

import logging
import time
from typing import Any

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.mcpserver.exceptions import ToolError

from .users import User, UserStore

log = logging.getLogger(__name__)

QUOTA_MARKER = "Daily limit reached"


def _denied(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _get(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def summarize_call(tool: str, args: dict[str, Any]) -> str:
    """Short, human-readable description of a tool call for the activity log."""
    try:
        if tool == "search_flights":
            text = f"{str(args.get('origin', '?')).upper()}→{str(args.get('destination', '?')).upper()} {args.get('departure_date', '')}"
            if args.get("return_date"):
                text += f" ↩ {args['return_date']}"
            return text
        if tool == "cheapest_dates":
            text = (
                f"{str(args.get('origin', '?')).upper()}→{str(args.get('destination', '?')).upper()} "
                f"{args.get('start_date', '')} … {args.get('end_date', '')}"
            )
            if args.get("trip_length_days"):
                text += f" ({args['trip_length_days']} d trip)"
            return text
        if tool == "multi_city":
            legs = args.get("legs") or []
            return ", ".join(
                f"{str(_get(leg, 'origin', '?')).upper()}→{str(_get(leg, 'destination', '?')).upper()} {_get(leg, 'date', '')}"
                for leg in legs[:6]
            )
        if tool == "find_airport":
            return f"“{str(args.get('query', ''))[:40]}”"
    except Exception:  # never let logging break a call
        pass
    return ""


def _result_count(result: Any) -> str:
    structured = _get(result, "structuredContent") or _get(result, "structured_content")
    if not isinstance(structured, dict):
        return ""
    if "total_found" in structured:
        return f"{structured['total_found']} results"
    if "dates" in structured:
        priced = [d for d in structured["dates"] if d.get("price") is not None]
        return f"{len(priced)}/{len(structured['dates'])} dates priced"
    if "legs" in structured:
        return f"{len(structured['legs'])} legs"
    if "airports" in structured:
        n = len(structured["airports"])
        return f"{n} match" if n == 1 else f"{n} matches"
    return ""


def _error_text(result: Any) -> str:
    for item in _get(result, "content") or []:
        text = _get(item, "text")
        if text:
            return str(text)
    return ""


class AccessControl:
    """Resolves the calling user from the request's access token."""

    def __init__(self, users: UserStore) -> None:
        self.users = users

    def current_user(self) -> User | None:
        token = get_access_token()
        if token is None or token.subject is None:
            return None
        try:
            user = self.users.get(int(token.subject))
        except (TypeError, ValueError):
            return None
        return user if user and user.can_sign_in() else None

    # -- used inside tools ---------------------------------------------------

    def charge(self, amount: int) -> None:
        """Charge `amount` Google searches against the caller's daily quota (fail closed)."""
        user = self.current_user()
        if user is None:
            raise ToolError("Not signed in or access was revoked.")
        if amount <= 0:
            return
        allowed, used, quota = self.users.try_charge(user.id, amount)
        if not allowed:
            remaining = max(0, quota - used)
            raise ToolError(
                f"{QUOTA_MARKER}: this request needs {amount} searches, {remaining} of {quota} left today. "
                "The limit resets at midnight."
            )

    def refund(self, amount: int) -> None:
        """Give back searches that Google did not answer."""
        user = self.current_user()
        if user is not None:
            self.users.refund(user.id, amount)

    # -- ServerMiddleware ------------------------------------------------------

    async def __call__(self, ctx: Any, call_next: Any) -> Any:
        method = getattr(ctx, "method", None)
        if method == "tools/list":
            result = await call_next(ctx)
            user = self.current_user()
            allowed = user.tools if user else set()
            tools = _get(result, "tools")
            if isinstance(result, dict) and isinstance(tools, list):
                return {**result, "tools": [t for t in tools if _get(t, "name") in allowed]}
            if tools is not None and hasattr(result, "model_copy"):
                return result.model_copy(update={"tools": [t for t in tools if _get(t, "name") in allowed]})
            return result

        if method != "tools/call":
            return await call_next(ctx)

        params = getattr(ctx, "params", None) or {}
        name = str(_get(params, "name", ""))
        args = _get(params, "arguments") or {}
        args = args if isinstance(args, dict) else {}
        user = self.current_user()
        summary = summarize_call(name, args)

        if user is None:
            return _denied("Not signed in or access was revoked.")
        if name not in user.tools:
            self.users.log(actor=user.username, kind="tool", status="denied", user=user, tool=name, summary=summary)
            return _denied(f"You don't have access to the tool “{name}”. Ask the administrator to enable it.")

        started = time.monotonic()
        try:
            result = await call_next(ctx)
        except Exception as exc:
            duration = int((time.monotonic() - started) * 1000)
            self.users.log(
                actor=user.username, kind="tool", status="error", user=user, tool=name,
                summary=f"{summary} · {type(exc).__name__}", duration_ms=duration,
            )
            raise
        duration = int((time.monotonic() - started) * 1000)
        if _get(result, "isError") or _get(result, "is_error"):
            message = _error_text(result)
            status = "quota" if QUOTA_MARKER in message else "error"
            detail = message.split(":", 1)[-1].strip()[:120] if message else ""
            self.users.log(
                actor=user.username, kind="tool", status=status, user=user, tool=name,
                summary=f"{summary} · {detail}" if detail else summary, duration_ms=duration,
            )
        else:
            count = _result_count(result)
            self.users.log(
                actor=user.username, kind="tool", status="ok", user=user, tool=name,
                summary=f"{summary} · {count}" if count else summary, duration_ms=duration,
            )
        return result
