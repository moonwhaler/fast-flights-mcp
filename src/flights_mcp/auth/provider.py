"""Multi-user OAuth 2.1 authorization server for the MCP endpoint.

Flow (Claude custom connector):
  /register (DCR)  ->  /authorize  ->  /login (username + password)  ->  redirect with code
  ->  /token (PKCE verified by the SDK)  ->  Bearer token for /mcp

Every token belongs to a user and a "token family" (one Claude connection). The user's
status and expiry are checked on every token use, so disabling a user is immediate.
"""

from __future__ import annotations

import logging
import secrets
import time
from typing import Any
from urllib.parse import urlparse

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

from ..config import Settings
from ..users import User, UserStore
from .store import Store

log = logging.getLogger(__name__)

SCOPE = "flights"
PENDING_TTL = 600
CODE_TTL = 300
REPLAY_GRACE = 10  # seconds in which a reused refresh token counts as a client retry, not as theft
_LOCAL_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}


def _canonical(url: str) -> str:
    return url.rstrip("/")


class UserOAuthProvider:
    """Implements mcp.server.auth.provider.OAuthAuthorizationServerProvider."""

    def __init__(self, settings: Settings, store: Store, users: UserStore) -> None:
        self.settings = settings
        self.store = store
        self.users = users

    # -- helpers -----------------------------------------------------------

    def redirect_allowed(self, uri: str) -> bool:
        if uri in self.settings.allowed_redirect_uris:
            return True
        if self.settings.allow_localhost_redirects:
            parsed = urlparse(uri)
            if parsed.scheme == "http" and (parsed.hostname or "") in _LOCAL_HOSTS:
                return True
        return False

    def _active_user(self, user_id: int | str | None) -> User | None:
        try:
            user = self.users.get(int(user_id)) if user_id is not None else None
        except (TypeError, ValueError):
            return None
        return user if user and user.can_sign_in() else None

    # -- clients -----------------------------------------------------------

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        info = self.store.get_client(client_id)
        return OAuthClientInformationFull.model_validate(info) if info else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in client_info.redirect_uris or []]
        if not uris:
            raise RegistrationError(error="invalid_redirect_uri", error_description="redirect_uris required")
        rejected = [u for u in uris if not self.redirect_allowed(u)]
        if rejected:
            log.warning("Rejected client registration with redirect_uris=%s", rejected)
            raise RegistrationError(
                error="invalid_redirect_uri",
                error_description=f"redirect_uri not allowed by this server: {rejected[0]}",
            )
        info = client_info.model_dump(mode="json", exclude_none=True)
        if info.get("client_name"):
            info["client_name"] = str(info["client_name"])[:80]
        self.store.add_client(client_info.client_id, info, self.settings.max_clients)
        log.info("Registered OAuth client %s (%s)", client_info.client_id, info.get("client_name", "unnamed"))

    # -- authorization -----------------------------------------------------

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        if params.resource and _canonical(params.resource) != _canonical(self.settings.resource_url):
            raise AuthorizeError(
                error="invalid_target",
                error_description=f"Unknown resource; this server only issues tokens for {self.settings.resource_url}",
            )
        scopes = params.scopes or [SCOPE]
        if any(scope != SCOPE for scope in scopes):
            raise AuthorizeError(error="invalid_scope", error_description=f"Only the '{SCOPE}' scope is supported")
        self.store.purge_expired()
        self.store.touch_client(client.client_id)
        request_id = secrets.token_urlsafe(32)
        self.store.put_pending(
            request_id,
            client.client_id,
            {
                "redirect_uri": str(params.redirect_uri),
                "redirect_uri_provided_explicitly": params.redirect_uri_provided_explicitly,
                "state": params.state,
                "code_challenge": params.code_challenge,
                "scopes": scopes,
            },
            PENDING_TTL,
        )
        return f"{self.settings.public_url}/login?req={request_id}"

    def pending_for_display(self, request_id: str) -> dict[str, Any] | None:
        pending = self.store.get_pending(request_id)
        if not pending:
            return None
        client = self.store.get_client(pending["client_id"]) or {}
        parsed = urlparse(pending["redirect_uri"])
        return {
            "client_name": (client.get("client_name") or "Unknown app")[:80],
            "redirect_host": parsed.netloc,
            "redirect_origin": f"{parsed.scheme}://{parsed.netloc}",
        }

    def complete_authorization(self, request_id: str, user: User) -> str | None:
        """Consume a pending request after a successful login; return the client redirect URL."""
        if not user.can_sign_in():
            return None
        pending = self.store.pop_pending(request_id)
        if not pending:
            return None
        code = secrets.token_urlsafe(32)
        self.store.put_code(
            code,
            pending["client_id"],
            user.id,
            {
                "scopes": pending["scopes"],
                "code_challenge": pending["code_challenge"],
                "redirect_uri": pending["redirect_uri"],
                "redirect_uri_provided_explicitly": pending["redirect_uri_provided_explicitly"],
            },
            int(time.time()) + CODE_TTL,
        )
        self.store.touch_client(pending["client_id"])
        return construct_redirect_uri(pending["redirect_uri"], code=code, state=pending["state"])

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        data = self.store.get_code(authorization_code)
        if not data or data["client_id"] != client.client_id or not self._active_user(data["user_id"]):
            return None
        return AuthorizationCode(
            code=authorization_code,
            scopes=data["scopes"],
            expires_at=float(data["expires_at"]),
            client_id=data["client_id"],
            code_challenge=data["code_challenge"],
            redirect_uri=data["redirect_uri"],
            redirect_uri_provided_explicitly=data["redirect_uri_provided_explicitly"],
            resource=self.settings.resource_url,
            subject=str(data["user_id"]),
        )

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        user = self._active_user(authorization_code.subject)
        if not self.store.delete_code(authorization_code.code) or user is None:
            raise TokenError(error="invalid_grant", error_description="authorization code is no longer valid")
        token, _ = self._issue(user, client.client_id, authorization_code.scopes)
        return token

    # -- tokens ------------------------------------------------------------

    def _issue(
        self,
        user: User,
        client_id: str,
        scopes: list[str],
        *,
        family_id: str | None = None,
        consume_refresh: str | None = None,
    ) -> tuple[OAuthToken, str]:
        now = int(time.time())
        access = secrets.token_urlsafe(32)
        refresh = secrets.token_urlsafe(48)
        family = self.store.issue_tokens(
            user_id=user.id,
            client_id=client_id,
            scopes=scopes,
            resource=self.settings.resource_url,
            access_token=access,
            access_expires_at=now + self.settings.access_token_ttl,
            refresh_token=refresh,
            refresh_expires_at=now + self.settings.refresh_token_ttl,
            family_id=family_id,
            consume_refresh=consume_refresh,
        )
        if family is None:
            raise TokenError(error="invalid_grant", error_description="refresh token already used")
        self.store.touch_client(client_id)
        token = OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self.settings.access_token_ttl,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )
        return token, family

    async def load_refresh_token(self, client: OAuthClientInformationFull, refresh_token: str) -> RefreshToken | None:
        row = self.store.get_refresh_token(refresh_token)
        if not row or row["client_id"] != client.client_id or not self._active_user(row["user_id"]):
            return None
        if row["used_at"] is not None:
            if time.time() - row["used_at"] > REPLAY_GRACE:
                log.warning("Refresh token replayed; signing out connection of user %s", row["user_id"])
                self.store.revoke_family(row["family_id"])
            return None
        return RefreshToken(
            token=refresh_token,
            client_id=row["client_id"],
            scopes=row["scopes"].split(),
            expires_at=int(row["expires_at"]),
            resource=row["resource"],
            subject=str(row["user_id"]),
        )

    async def exchange_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: RefreshToken, scopes: list[str]
    ) -> OAuthToken:
        row = self.store.get_refresh_token(refresh_token.token)
        user = self._active_user(refresh_token.subject)
        if row is None or user is None:
            raise TokenError(error="invalid_grant", error_description="refresh token is no longer valid")
        token, _ = self._issue(
            user,
            client.client_id,
            scopes or refresh_token.scopes,
            family_id=row["family_id"],
            consume_refresh=refresh_token.token,
        )
        return token

    async def load_access_token(self, token: str) -> AccessToken | None:
        row = self.store.get_access_token(token)
        if not row:
            return None
        if int(row["expires_at"]) < time.time():
            self.store.delete_access_token(token)
            return None
        user = self._active_user(row["user_id"])
        if user is None:
            return None
        self.store.touch_family(row["family_id"], int(row["last_used_at"]))
        if not user.last_seen_at or time.time() - user.last_seen_at > 60:
            self.users.touch(user.id)
        return AccessToken(
            token=token,
            client_id=row["client_id"],
            scopes=row["scopes"].split(),
            expires_at=int(row["expires_at"]),
            resource=row["resource"],
            subject=str(user.id),
            claims={"family_id": row["family_id"], "username": user.username},
        )

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        family = self.store.family_of_token(token.token)
        if family:
            self.store.revoke_family(family)
