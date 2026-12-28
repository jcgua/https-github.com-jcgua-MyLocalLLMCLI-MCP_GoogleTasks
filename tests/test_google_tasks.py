"""Offline tests for the Google Tasks connector and real MCP transport."""

import json
import os
from datetime import datetime, timezone
from pathlib import Path
import stat
import sys
import tempfile
from types import ModuleType
import unittest
from unittest.mock import Mock, patch

from google_tasks.auth import (ConnectorError, TokenStore, READONLY_SCOPE,
                                          TOKEN_URI, authorize, access_token)
from google_tasks.client import (GoogleTasksClient, GoogleTasksTransport,
                                            MAX_RESPONSE_BYTES, API_BASE)
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


CLIENT = {"installed": {"client_id": "test-desktop-id",
                        "client_secret": "test-secret", "token_uri": TOKEN_URI,
                        "auth_uri": "https://accounts.google.com/o/oauth2/auth",
                        "redirect_uris": ["http://localhost"]}}
TOKEN = {"token": "dummy-access", "refresh_token": "dummy-refresh",
         "client_id": "test-desktop-id", "client_secret": "test-secret",
         "token_uri": TOKEN_URI, "scopes": [READONLY_SCOPE]}


def fake_credentials(data=None, granted=None):
    contents = TOKEN if data is None else data
    return Mock(scopes=contents["scopes"], granted_scopes=granted,
                to_json=Mock(return_value=json.dumps(contents)))


class CredentialTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = TokenStore(Path(self.tmp.name) / "credentials")
        self.store.ensure_directory()
        self.store.client_path.write_text(json.dumps(CLIENT))
        self.store.client_path.chmod(0o600)

    def test_explicit_auth_readonly_pkce_and_private_token(self):
        flow = Mock()
        flow.run_local_server.return_value = fake_credentials()
        factory = Mock(return_value=flow)
        authorize(self.store, flow_factory=factory, open_browser=False)
        factory.assert_called_once_with(CLIENT, scopes=[READONLY_SCOPE], autogenerate_code_verifier=True)
        kwargs = flow.run_local_server.call_args.kwargs
        self.assertEqual(kwargs["host"], "127.0.0.1")
        self.assertEqual(kwargs["port"], 0)
        self.assertFalse(kwargs["open_browser"])
        self.assertEqual(kwargs["include_granted_scopes"], "false")
        self.assertEqual(self.store.read_token(), TOKEN)
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.store.token_path.stat().st_mode), 0o600)
        with self.assertRaisesRegex(ConnectorError, "already exists"):
            authorize(self.store, flow_factory=factory)
        self.assertEqual(factory.call_count, 1)

    def test_reject_broad_token_and_granted_scopes(self):
        with self.assertRaisesRegex(ConnectorError, "read-only"):
            self.store.write_token(fake_credentials({**TOKEN, "scopes": ["https://www.googleapis.com/auth/tasks"]}))
        with self.assertRaisesRegex(ConnectorError, "read-only"):
            self.store.write_token(fake_credentials(granted=[READONLY_SCOPE, "https://www.googleapis.com/auth/drive"]))
        self.assertFalse(self.store.token_path.exists())

    def test_reject_missing_scope_metadata_or_malicious_endpoint(self):
        for invalid in [{**TOKEN, "scopes": []}, {**TOKEN, "scopes": [["bad"]]},
                        {**TOKEN, "token_uri": "https://example.invalid/token"}]:
            self.store.token_path.write_text(json.dumps(invalid))
            self.store.token_path.chmod(0o600)
            with self.assertRaises(ConnectorError):
                self.store.read_token()

    def test_reject_web_client_and_unexpected_endpoint(self):
        for invalid in [{"web": CLIENT["installed"]},
                        {"installed": {**CLIENT["installed"], "auth_uri": "https://example.invalid/auth"}}]:
            self.store.client_path.write_text(json.dumps(invalid))
            with self.assertRaises(ConnectorError):
                self.store.read_client()

    @unittest.skipUnless(os.name == "posix", "POSIX file permission test")
    def test_reject_loose_permissions_and_symlinks(self):
        self.store.client_path.chmod(0o644)
        with self.assertRaisesRegex(ConnectorError, "chmod 600"):
            self.store.read_client()
        self.store.client_path.chmod(0o600)
        self.store.token_path.symlink_to(self.store.client_path)
        with self.assertRaisesRegex(ConnectorError, "symbolic link"):
            self.store.read_token()
        with self.assertRaisesRegex(ConnectorError, "symbolic link"):
            self.store.write_token(fake_credentials(), replace=True)
        self.assertEqual(self.store.read_client(), CLIENT)

    def test_replace_requires_explicit_argument(self):
        self.store.write_token(fake_credentials())
        new = {**TOKEN, "token": "new"}
        with self.assertRaisesRegex(ConnectorError, "already exists"):
            self.store.write_token(fake_credentials(new))
        self.assertEqual(self.store.read_token(), TOKEN)
        self.store.write_token(fake_credentials(new), replace=True)
        self.assertEqual(self.store.read_token()["token"], "new")

    def test_oauth_exception_is_sanitized(self):
        flow = Mock()
        flow.run_local_server.side_effect = RuntimeError("DO_NOT_LEAK_SECRET")
        with self.assertRaises(ConnectorError) as ctx:
            authorize(self.store, flow_factory=Mock(return_value=flow))
        self.assertNotIn("DO_NOT_LEAK_SECRET", str(ctx.exception))
        self.assertFalse(self.store.token_path.exists())

    def test_refresh_with_google_library_contract_and_private_save(self):
        # Exercise the dependency boundary without a real account or network.
        self.store.write_token(fake_credentials())
        new = {**TOKEN, "token": "renewed"}
        credential = fake_credentials(new)
        credential.valid = False
        credential.token = "renewed"
        request = Mock(return_value=Mock())
        def refresh(callback):
            callback(TOKEN_URI, method="POST", body=b"mock", headers={})
            credential.valid = True
        credential.refresh.side_effect = refresh
        requests = ModuleType("requests")
        session = Mock()
        session.__enter__ = Mock(return_value=session)
        session.__exit__ = Mock(return_value=False)
        requests.Session = Mock(return_value=session)
        credential_module = ModuleType("google.oauth2.credentials")
        credential_module.Credentials = Mock()
        credential_module.Credentials.from_authorized_user_info.return_value = credential
        transport_module = ModuleType("google.auth.transport.requests")
        transport_module.Request = Mock(return_value=request)
        modules = {"requests": requests, "google": ModuleType("google"),
                   "google.oauth2": ModuleType("google.oauth2"),
                   "google.oauth2.credentials": credential_module,
                   "google.auth": ModuleType("google.auth"),
                   "google.auth.transport": ModuleType("google.auth.transport"),
                   "google.auth.transport.requests": transport_module}
        with patch.dict(sys.modules, modules):
            self.assertEqual(access_token(self.store), "renewed")
        self.assertFalse(session.trust_env)
        self.assertEqual(request.call_args.kwargs["timeout"], 10)
        self.assertFalse(request.call_args.kwargs["allow_redirects"])
        self.assertEqual(self.store.read_token()["token"], "renewed")


class ClientTest(unittest.TestCase):
    def setUp(self):
        self.transport = Mock()
        self.client = GoogleTasksClient(self.transport)

    def test_lists_and_pagination(self):
        self.transport.get.return_value = {"items": [{"id": "list1", "title": "Home", "etag": "ignored"}],
                                           "nextPageToken": "next"}
        output = self.client.list_tasklists(2, "previous")
        self.assertEqual(output, {"items": [{"id": "list1", "title": "Home"}],
                                  "next_page_token": "next", "has_more": True})
        self.transport.get.assert_called_once_with("/users/@me/lists",
            {"maxResults": 2, "pageToken": "previous", "fields": "nextPageToken,items(id,title)"})

    def test_tasks_pending_by_default_and_completed_opt_in(self):
        self.transport.get.return_value = {"items": [{"id": "t1", "title": "Read", "status": "needsAction",
                                                      "due": "2026-12-28T00:00:00.000Z", "notes": "not requested"}]}
        result = self.client.list_tasks("list1")
        self.assertEqual(result["items"][0]["due_date"], "2026-12-28")
        self.assertNotIn("notes", result["items"][0])
        self.assertEqual(self.transport.get.call_args.args[1]["showCompleted"], "false")
        self.client.list_tasks("list1", include_completed=True)
        self.assertEqual(self.transport.get.call_args.args[1]["showCompleted"], "true")
        self.assertEqual(self.transport.get.call_args.args[1]["showHidden"], "true")
        self.assertEqual(self.transport.get.call_args.args[1]["showDeleted"], "false")
        self.assertNotIn("completedMin", self.transport.get.call_args.args[1])
        self.assertNotIn("dueMin", self.transport.get.call_args.args[1])

    def test_completion_filters_enable_hidden_and_completed_automatically(self):
        self.transport.get.return_value = {"items": [
            {"id": "t1", "status": "completed", "completed": "2026-12-10T17:00:00Z"}],
            "nextPageToken": "next"}
        result = self.client.list_tasks("list1", completed_min="2026-12-07T00:00:00-06:00",
                                        completed_max="2026-12-13T23:59:59.999999-06:00")
        params = self.transport.get.call_args.args[1]
        self.assertEqual(params["completedMin"], "2026-12-07T06:00:00.000000Z")
        self.assertEqual(params["completedMax"], "2026-12-14T05:59:59.999999Z")
        self.assertEqual(params["showCompleted"], "true")
        self.assertEqual(params["showHidden"], "true")
        self.assertEqual(result["items"][0]["completed"], "2026-12-10T17:00:00Z")
        self.assertTrue(result["has_more"])
        self.assertEqual(result["next_page_token"], "next")

    def test_local_completion_dates_cover_full_days(self):
        self.transport.get.return_value = {"items": []}
        self.client.list_tasks("list1", completed_min="2026-12-07", completed_max="2026-12-13")
        params = self.transport.get.call_args.args[1]
        expected_min = datetime(2026, 12, 7).astimezone(timezone.utc)
        expected_max = datetime(2026, 12, 13, 23, 59, 59, 999999).astimezone(timezone.utc)
        self.assertEqual(params["completedMin"], expected_min.isoformat(timespec="microseconds").replace("+00:00", "Z"))
        self.assertEqual(params["completedMax"], expected_max.isoformat(timespec="microseconds").replace("+00:00", "Z"))

    def test_due_dates_are_calendar_dates_and_do_not_enable_completed(self):
        self.transport.get.return_value = {"items": []}
        self.client.list_tasks("list1", due_min="2026-12-07", due_max="2026-12-13")
        params = self.transport.get.call_args.args[1]
        self.assertEqual(params["dueMin"], "2026-12-07T00:00:00.000000Z")
        self.assertEqual(params["dueMax"], "2026-12-13T23:59:59.999999Z")
        self.assertEqual(params["showCompleted"], "false")
        self.assertEqual(params["showHidden"], "false")

    def test_all_filters_and_pagination_are_forwarded(self):
        self.transport.get.return_value = {"items": []}
        self.client.list_tasks("list1", 2, "previous", completed_min="2026-12-07T00:00:00Z",
                               completed_max="2026-12-13T23:59:59Z",
                               due_min="2026-12-01", due_max="2026-12-01")
        params = self.transport.get.call_args.args[1]
        self.assertEqual(params["maxResults"], 2)
        self.assertEqual(params["pageToken"], "previous")
        self.assertEqual(params["completedMin"], "2026-12-07T00:00:00.000000Z")
        self.assertEqual(params["completedMax"], "2026-12-13T23:59:59.000000Z")
        self.assertEqual(params["dueMin"], "2026-12-01T00:00:00.000000Z")
        self.assertEqual(params["dueMax"], "2026-12-01T23:59:59.999999Z")

    def test_one_sided_completion_filter(self):
        self.transport.get.return_value = {}
        self.client.list_tasks("list1", completed_max="2026-12-13")
        params = self.transport.get.call_args.args[1]
        self.assertNotIn("completedMin", params)
        self.assertIn("completedMax", params)
        self.assertEqual(params["showCompleted"], "true")

    def test_invalid_date_filters_fail_before_network(self):
        for filters in [
            {"completed_min": "2026-02-30"},
            {"completed_max": "2026-12-13T12:00:00"},
            {"completed_min": "2026-12-13T00:00:00+01:60"},
            {"completed_min": "2026-12-13T00:00:00+24:00"},
            {"completed_max": "2026-12-13T00:00:00Z\n"},
            {"completed_min": "2026-12-13", "completed_max": "2026-12-07"},
            {"completed_min": "2026-12-07T01:00:00-06:00", "completed_max": "2026-12-07T06:00:00Z"},
            {"due_min": "2026-12-13", "due_max": "2026-12-07"},
            {"due_min": "2026-12-07T00:00:00Z"},
            {"due_min": "20261207"},
            {"due_max": True},
        ]:
            with self.subTest(filters=filters), self.assertRaises(ConnectorError):
                self.client.list_tasks("list1", **filters)
        self.transport.get.assert_not_called()

    def test_detail_limits_notes_and_ignores_links(self):
        self.transport.get.return_value = {"id": "t1", "title": "Task", "notes": "N" * 2000,
                                           "webViewLink": "http://example.invalid", "status": "completed"}
        result = self.client.get_task("@default", "t1")
        self.assertEqual(self.transport.get.call_args.args[0], "/lists/%40default/tasks/t1")
        self.assertEqual(len(result["notes"]), 1200)
        self.assertTrue(result["content_truncated"])
        self.assertNotIn("webViewLink", result)

    def test_invalid_arguments_no_network(self):
        for operation in [lambda: self.client.list_tasklists(11), lambda: self.client.list_tasklists(True),
                          lambda: self.client.list_tasks("../abc"), lambda: self.client.list_tasks("x", include_completed=1),
                          lambda: self.client.get_task("x", ".."), lambda: self.client.list_tasklists(2, "\n")]:
            with self.assertRaises(ConnectorError):
                operation()
        self.transport.get.assert_not_called()

    def test_empty_page_and_malformed_response(self):
        self.transport.get.return_value = {}
        self.assertEqual(self.client.list_tasks("x"), {"items": [], "next_page_token": None, "has_more": False})
        self.transport.get.return_value = {"items": "invalid"}
        with self.assertRaises(ConnectorError):
            self.client.list_tasks("x")

    def test_oversized_result_asks_for_smaller_page_without_dropping_items(self):
        self.transport.get.return_value = {"items": [{"id": "i" * 400 + str(i), "title": "t" * 180} for i in range(10)]}
        with self.assertRaisesRegex(ConnectorError, "smaller page_size"):
            self.client.list_tasks("list", 10)


class TransportTest(unittest.TestCase):
    def make_transport(self, status=200, chunks=(b'{"items":[]}',)):
        response = Mock(status_code=status)
        response.iter_content.return_value = iter(chunks)
        response.__enter__ = Mock(return_value=response)
        response.__exit__ = Mock(return_value=False)
        session = Mock()
        session.__enter__ = Mock(return_value=session)
        session.__exit__ = Mock(return_value=False)
        session.get.return_value = response
        token_provider = Mock(return_value="dummy-token")
        transport = GoogleTasksTransport(token_provider=token_provider, session_factory=Mock(return_value=session))
        return transport, session, token_provider

    def test_only_fixed_google_get_no_redirect_or_ambient_proxy(self):
        transport, session, token_provider = self.make_transport()
        self.assertEqual(transport.get("/users/@me/lists", {}), {"items": []})
        self.assertFalse(session.trust_env)
        args, kwargs = session.get.call_args
        self.assertEqual(args[0], API_BASE + "/users/@me/lists")
        self.assertFalse(kwargs["allow_redirects"])
        self.assertEqual(kwargs["headers"]["Authorization"], "Bearer dummy-token")
        token_provider.assert_called_once()

    def test_api_errors_do_not_read_or_disclose_body(self):
        for status in (301, 401, 403, 404, 429, 500):
            transport, session, _ = self.make_transport(status, (b"SECRET",))
            with self.assertRaises(ConnectorError) as ctx:
                transport.get("/users/@me/lists", {})
            self.assertNotIn("SECRET", str(ctx.exception))
            session.get.return_value.iter_content.assert_not_called()

    def test_bounded_response(self):
        transport, _, _ = self.make_transport(chunks=(b"x" * (MAX_RESPONSE_BYTES + 1),))
        with self.assertRaisesRegex(ConnectorError, "exceeds"):
            transport.get("/users/@me/lists", {})

    def test_missing_credentials_no_http_request(self):
        transport, session, provider = self.make_transport()
        provider.side_effect = ConnectorError("Missing token.json")
        with self.assertRaisesRegex(ConnectorError, "Missing token"):
            transport.get("/users/@me/lists", {})
        session.get.assert_not_called()


class MCPIntegrationTest(unittest.IsolatedAsyncioTestCase):
    async def test_real_mcp_without_google_credentials(self):
        """Discover tools without authorization or network; no real HOME."""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(__file__).resolve().parents[1] / "google_tasks_mcp.py"
            params = StdioServerParameters(command=sys.executable, args=[str(script)],
                                           cwd=tmp, env={"HOME": tmp, "USERPROFILE": tmp})
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                    self.assertEqual(set(tools), {"list_tasklists", "list_tasks", "get_task"})
                    self.assertTrue(all(tool.annotations.readOnlyHint for tool in tools.values()))
                    result = await session.call_tool("list_tasklists", {})
                    self.assertTrue(result.isError)
                    self.assertIn("Missing token.json", result.content[0].text)

    async def test_real_mcp_fake_google_backend(self):
        """Use the actual MCP SDK and a fake Google transport, with no host dependency."""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "fake_server.py"
            repo = Path(__file__).resolve().parents[1]
            script.write_text(
                f"import sys\nsys.path.insert(0, {str(repo)!r})\n"
                "from google_tasks_mcp import create_server\n"
                "from google_tasks.client import GoogleTasksClient\n"
                "class Fake:\n"
                "    def get(self,path,params):\n"
                "        assert path == '/users/@me/lists'\n"
                "        return {'items':[{'id':'l1','title':'Demo list'}]}\n"
                "create_server(lambda: GoogleTasksClient(Fake())).run(transport='stdio')\n")
            params = StdioServerParameters(command=sys.executable, args=[str(script)], cwd=tmp)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool("list_tasklists", {"page_size": 2})
                    self.assertFalse(result.isError, result)
                    self.assertEqual(json.loads(result.content[0].text)["items"],
                                     [{"id": "l1", "title": "Demo list"}])
                    self.assertIsNone(result.structuredContent)
                    result = await session.call_tool("list_tasklists", {"page_size": 99})
                    self.assertTrue(result.isError)

    async def test_real_mcp_date_filter_contract(self):
        """Validate the real tool schema and transport query, not only Python calls."""
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "fake_server.py"
            repo = Path(__file__).resolve().parents[1]
            script.write_text(
                f"import sys\nsys.path.insert(0, {str(repo)!r})\n"
                "from google_tasks_mcp import create_server\n"
                "from google_tasks.client import GoogleTasksClient\n"
                "class Fake:\n"
                "    def get(self,path,params):\n"
                "        assert path == '/lists/l1/tasks'\n"
                "        assert params['completedMin'] == '2026-12-07T06:00:00.000000Z'\n"
                "        assert params['completedMax'] == '2026-12-14T05:59:59.999999Z'\n"
                "        assert params['dueMin'] == '2026-12-01T00:00:00.000000Z'\n"
                "        assert params['dueMax'] == '2026-12-31T23:59:59.999999Z'\n"
                "        assert params['showCompleted'] == params['showHidden'] == 'true'\n"
                "        return {'items':[{'id':'t1','title':'Done','status':'completed',"
                "'completed':'2026-12-10T17:00:00Z'}]}\n"
                "create_server(lambda: GoogleTasksClient(Fake())).run(transport='stdio')\n")
            params = StdioServerParameters(command=sys.executable, args=[str(script)], cwd=tmp)
            async with stdio_client(params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    tools = {tool.name: tool for tool in (await session.list_tools()).tools}
                    self.assertEqual(set(tools), {"list_tasklists", "list_tasks", "get_task"})
                    schema = tools["list_tasks"].inputSchema
                    self.assertEqual(schema["required"], ["list_id"])
                    self.assertTrue({"completed_min", "completed_max", "due_min", "due_max"}
                                    <= schema["properties"].keys())
                    result = await session.call_tool("list_tasks", {
                        "list_id": "l1", "completed_min": "2026-12-07T00:00:00-06:00",
                        "completed_max": "2026-12-13T23:59:59.999999-06:00",
                        "due_min": "2026-12-01", "due_max": "2026-12-31"})
                    self.assertFalse(result.isError, result)
                    self.assertEqual(json.loads(result.content[0].text)["items"][0]["title"], "Done")
                    self.assertIsNone(result.structuredContent)
                    result = await session.call_tool("list_tasks", {"list_id": "l1",
                        "completed_min": "2026-12-14", "completed_max": "2026-12-07"})
                    self.assertTrue(result.isError)


if __name__ == "__main__":
    unittest.main()
