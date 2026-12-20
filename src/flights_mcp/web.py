"""Shared web helpers: Jinja environment, security headers, display filters."""

from __future__ import annotations

import time
from datetime import datetime
from typing import Any
from zoneinfo import ZoneInfo

from jinja2 import Environment, PackageLoader, StrictUndefined
from starlette.responses import HTMLResponse
from starlette.routing import Mount
from starlette.staticfiles import StaticFiles

from .users import TOOL_CATALOG

MAX_BODY_BYTES = 256 * 1024


def security_headers(*, form_action: str = "'self'", hsts: bool = True) -> dict[str, str]:
    headers = {
        "Content-Security-Policy": (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            f"form-action {form_action}; frame-ancestors 'none'; base-uri 'none'"
        ),
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "same-origin",  # no-referrer would make browsers send Origin: null on form POSTs
        "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": "no-store",
    }
    if hsts:
        headers["Strict-Transport-Security"] = "max-age=31536000"
    return headers


def static_mount() -> Mount:
    return Mount("/static", app=StaticFiles(packages=[("flights_mcp", "static")]), name="static")


class Renderer:
    def __init__(self, timezone: str) -> None:
        self.tz = ZoneInfo(timezone)
        self.env = Environment(
            loader=PackageLoader("flights_mcp", "templates"),
            autoescape=True,  # explicit: escape everything, regardless of file extension
            undefined=StrictUndefined,
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.env.filters["datetime"] = self._datetime
        self.env.filters["date"] = self._date
        self.env.filters["ago"] = self._ago
        self.env.filters["pct_class"] = self._pct_class
        self.env.globals["TOOLS"] = TOOL_CATALOG

    def _datetime(self, ts: int | None) -> str:
        if not ts:
            return "—"
        return datetime.fromtimestamp(ts, self.tz).strftime("%d %b %Y, %H:%M")

    def _date(self, ts: int | None) -> str:
        if not ts:
            return "—"
        return datetime.fromtimestamp(ts, self.tz).strftime("%d %b %Y")

    @staticmethod
    def _ago(ts: int | None) -> str:
        if not ts:
            return "never"
        delta = int(time.time() - ts)
        if delta < 60:
            return "just now"
        for unit, seconds in (("d", 86400), ("h", 3600), ("min", 60)):
            if delta >= seconds:
                return f"{delta // seconds} {unit} ago"
        return "just now"

    @staticmethod
    def _pct_class(used: int, total: int) -> str:
        if total <= 0:
            return "w100"
        pct = min(100, round(used * 100 / total / 5) * 5)
        return f"w{pct}"

    def render(
        self,
        template: str,
        context: dict[str, Any] | None = None,
        *,
        status: int = 200,
        form_action: str = "'self'",
        hsts: bool = True,
    ) -> HTMLResponse:
        html = self.env.get_template(template).render(**(context or {}))
        return HTMLResponse(html, status_code=status, headers=security_headers(form_action=form_action, hsts=hsts))
