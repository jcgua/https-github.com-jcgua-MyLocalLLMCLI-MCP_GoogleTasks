"""Desktop OAuth authorization and private token storage.

Authorization is an explicit standalone action, never a model-callable tool.
"""

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import tempfile


READONLY_SCOPE = "https://www.googleapis.com/auth/tasks.readonly"
TOKEN_URI = "https://oauth2.googleapis.com/token"
AUTH_URIS = {"https://accounts.google.com/o/oauth2/auth",
             "https://accounts.google.com/o/oauth2/v2/auth"}
MAX_SECRET_BYTES = 65536
DEFAULT_DIRECTORY = Path.home() / ".config" / "mylocalllmcli" / "google-tasks"


class ConnectorError(RuntimeError):
    """Safe diagnostic that does not contain credentials or API response bodies."""


def _validate_scopes(scopes):
    if (not isinstance(scopes, (list, tuple, set)) or not all(isinstance(s, str) for s in scopes)
            or set(scopes) != {READONLY_SCOPE}):
        raise ConnectorError("Only the Google Tasks read-only OAuth scope is accepted. Authorize a fresh token.")


def _validate_token(data):
    if not isinstance(data, dict):
        raise ConnectorError("Invalid OAuth token file.")
    _validate_scopes(data.get("scopes"))
    if data.get("token_uri") != TOKEN_URI:
        raise ConnectorError("Unexpected OAuth token endpoint.")
    for key in ("client_id", "client_secret", "refresh_token"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise ConnectorError("OAuth token is incomplete. Run the authorization command.")


@dataclass(frozen=True)
class TokenStore:
    directory: Path = DEFAULT_DIRECTORY

    @property
    def client_path(self):
        return self.directory / "credentials.json"

    @property
    def token_path(self):
        return self.directory / "token.json"

    def ensure_directory(self):
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = self.directory.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise ConnectorError("OAuth directory must be a real directory, not a symlink.")
            if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
                raise ConnectorError("OAuth directory must be owned by you and private (chmod 700).")
        except OSError as exc:
            raise ConnectorError("Cannot access the private OAuth directory.") from exc

    def _read(self, path: Path) -> dict:
        self.ensure_directory()
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            if path.is_symlink():
                raise ConnectorError("OAuth files must not be symbolic links.")
            with os.fdopen(os.open(path, flags), "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode):
                    raise ConnectorError("OAuth files must be regular files.")
                if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
                    raise ConnectorError("OAuth files must be owned by you and private (chmod 600).")
                data = stream.read(MAX_SECRET_BYTES + 1)
            if len(data) > MAX_SECRET_BYTES:
                raise ConnectorError("OAuth file exceeds the allowed size.")
            result = json.loads(data)
        except FileNotFoundError as exc:
            raise ConnectorError(f"Missing {path.name}. Follow the Google Tasks authorization setup.") from exc
        except (OSError, ValueError, UnicodeError) as exc:
            raise ConnectorError(f"Cannot read {path.name}; check permissions and JSON format.") from exc
        if not isinstance(result, dict):
            raise ConnectorError("OAuth file must contain a JSON object.")
        return result

    def read_client(self):
        data = self._read(self.client_path)
        row = data.get("installed")
        if not isinstance(row, dict) or "web" in data:
            raise ConnectorError("Use a Google OAuth Desktop app client JSON, not a web client.")
        if row.get("auth_uri") not in AUTH_URIS or row.get("token_uri") != TOKEN_URI:
            raise ConnectorError("Unexpected Google OAuth endpoints in credentials.json.")
        if not all(isinstance(row.get(k), str) and row[k] for k in ("client_id", "client_secret")):
            raise ConnectorError("Desktop OAuth client JSON is incomplete.")
        # Keep only the known installed-app record; no environment or model input.
        return {"installed": row}

    def read_token(self):
        data = self._read(self.token_path)
        _validate_token(data)
        return data

    def write_token(self, credentials, *, replace: bool = False):
        """Validate the actual credential's scopes; atomically save private JSON."""
        _validate_scopes(credentials.scopes)
        if credentials.granted_scopes is not None:
            _validate_scopes(credentials.granted_scopes)
        try:
            raw = credentials.to_json()
            data = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise ConnectorError("Cannot serialize the OAuth credential.") from exc
        _validate_token(data)
        if len(raw.encode("utf-8")) > MAX_SECRET_BYTES:
            raise ConnectorError("OAuth token exceeds the allowed size.")
        self.ensure_directory()
        if self.token_path.is_symlink():
            raise ConnectorError("OAuth token must not be a symbolic link.")
        temp = None
        try:
            fd, temp = tempfile.mkstemp(prefix=".token-", dir=self.directory)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                if os.name == "posix":
                    os.fchmod(stream.fileno(), 0o600)
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            if replace:
                os.replace(temp, self.token_path)
            else:
                # Atomic no-overwrite operation: a second authorization cannot
                # silently replace an existing token.
                os.link(temp, self.token_path)
        except FileExistsError as exc:
            raise ConnectorError("A token already exists. Authorize with --replace to replace it.") from exc
        except OSError as exc:
            raise ConnectorError("Cannot save the private OAuth token.") from exc
        finally:
            if temp:
                Path(temp).unlink(missing_ok=True)


def authorize(store: TokenStore, *, replace=False, open_browser=True, flow_factory=None):
    """Only called from the standalone --authorize command."""
    config = store.read_client()
    if store.token_path.is_symlink():
        raise ConnectorError("OAuth token must not be a symbolic link.")
    if store.token_path.exists() and not replace:
        raise ConnectorError("A token already exists. Use --authorize --replace to request a new one.")
    try:
        if flow_factory is None:
            from google_auth_oauthlib.flow import InstalledAppFlow
            flow_factory = InstalledAppFlow.from_client_config
        flow = flow_factory(config, scopes=[READONLY_SCOPE], autogenerate_code_verifier=True)
        credentials = flow.run_local_server(host="127.0.0.1", port=0,
                                            open_browser=open_browser, timeout_seconds=180,
                                            prompt="consent", include_granted_scopes="false")
    except ImportError as exc:
        raise ConnectorError("Install requirements.txt in the server virtual environment.") from exc
    except Exception as exc:
        # OAuth exceptions can contain token or redirect information.
        raise ConnectorError("Google OAuth authorization failed or was cancelled. Check your desktop client and consent setup.") from exc
    store.write_token(credentials, replace=replace)


def access_token(store: TokenStore) -> str:
    """Read/refresh only the narrowly scoped token, on an approved API call."""
    data = store.read_token()
    try:
        import requests
        from google.oauth2.credentials import Credentials
        from google.auth.transport.requests import Request
    except ImportError as exc:
        raise ConnectorError("Install requirements.txt in the server virtual environment.") from exc
    try:
        credentials = Credentials.from_authorized_user_info(data, scopes=[READONLY_SCOPE])
        _validate_scopes(credentials.scopes)
        if not credentials.valid:
            with requests.Session() as refresh_session:
                refresh_session.trust_env = False
                request = Request(session=refresh_session)

                def limited_request(url, method="GET", body=None, headers=None, **kwargs):
                    if url != TOKEN_URI:
                        raise ConnectorError("Unexpected OAuth refresh endpoint.")
                    kwargs.pop("timeout", None)
                    kwargs.pop("allow_redirects", None)
                    return request(url, method=method, body=body, headers=headers,
                                   timeout=10, allow_redirects=False, **kwargs)

                credentials.refresh(limited_request)
            store.write_token(credentials, replace=True)
        if credentials.granted_scopes is not None:
            _validate_scopes(credentials.granted_scopes)
        if not credentials.valid or not isinstance(credentials.token, str) or not credentials.token:
            raise ConnectorError("OAuth access token unavailable.")
        return credentials.token
    except ConnectorError:
        raise
    except Exception as exc:
        raise ConnectorError("Google OAuth token could not be refreshed. Reauthorize with --authorize --replace.") from exc
