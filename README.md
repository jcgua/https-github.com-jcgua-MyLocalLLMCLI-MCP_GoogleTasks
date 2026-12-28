# MyLocalLLMCLI MCP Google Tasks

Version: 0.2.0

Standalone Python 3.11+ read-only Google Tasks MCP server, extracted from
MyLocalLLMCLI v0.3.1. No dependency on the CLI or Ollama.

## Scope and architecture

The connector is a separate local stdio MCP server. It is **read-only**:
there are no tools to create, edit, complete, move or delete tasks.
The harness and Tool Manager are unchanged. All discovered tools start
disabled and every invocation requires interactive confirmation by default.
An explicit host session autopilot grant can remove per-call prompts
without changing the read-only OAuth scope.

```mermaid
flowchart LR
    U[User] --> CLI[Local CLI]
    CLI <--> H[Harness]
    H <--> L[Local Ollama]
    H <--> TM[Tool Manager]
    TM <-->|Approved stdio tools/call| S[Google Tasks MCP server]
    S -->|HTTPS GET| G[Google Tasks API]
    S -->|Read or refresh| T[(Private OAuth token)]
    U -->|Explicit standalone authorization| O[Desktop OAuth browser flow]
    O --> T
```

The model sees selected task data returned by an approved tool, not
OAuth credentials, access tokens or refresh tokens. Task text is external,
untrusted data. Google Tasks requires network access to Google; model
inference can stay local. As with other subprocesses, the connector is not
an OS sandbox. Use only trusted server code and inspect proposed calls.

## 1. Install optional dependencies

From this server repository root, create its own virtual environment:

```bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
```

This installs the MCP SDK, Google OAuth libraries, and Requests. The base
CLI and other MCP servers do not require the Google libraries. On Windows,
use `.venv\Scripts\python.exe` instead of `./.venv/bin/python`.

## 2. Prepare a Google OAuth Desktop client

If you already created a **Desktop app** OAuth client for a previous
Google Tasks integration, you may reuse its client JSON, but **do not reuse
an old token** that might have broader scopes. The new flow requests
only `https://www.googleapis.com/auth/tasks.readonly`.

If you already authorized the read-only connector bundled with MyLocalLLMCLI,
its credential and token locations are unchanged. Skip steps 2–3 if that
existing token is valid; do not copy credentials into the new clone.

Otherwise follow Google's [Python quickstart](https://developers.google.com/workspace/tasks/quickstart/python):

1. Open the [Google Cloud Console](https://console.cloud.google.com/) and choose or create a project.
2. Enable the Google Tasks API.
3. Configure the OAuth consent screen in Google Auth Platform. For a personal Gmail
   account, choose the appropriate External audience and add your account as
   a test user if the project is in Testing.
4. Under Clients, create an OAuth client of type **Desktop app** and download
   its JSON. Do not use a web client or service account.
5. Save that JSON in the private location below, outside the clone.

```bash
mkdir -p ~/.config/mylocalllmcli/google-tasks
chmod 700 ~/.config/mylocalllmcli/google-tasks
cp "/path/to/downloaded-desktop-client.json" ~/.config/mylocalllmcli/google-tasks/credentials.json
chmod 600 ~/.config/mylocalllmcli/google-tasks/credentials.json
```

On macOS/Linux the connector rejects symlinks and OAuth files or directories
with group/other permissions. Keep the credential directory out of synced
or shared folders. Neither the downloaded client JSON nor any token
belongs in Git, chat, command arguments, TOML, or model context.

## 3. Authorize on your Mac

Run the following command directly in the shell (not inside the LLM CLI):

```bash
./.venv/bin/python google_tasks_mcp.py --authorize
```

The official OAuth library uses PKCE and a loopback callback at
`127.0.0.1` on an ephemeral port. It opens your local browser for Google
consent. Confirm that you are signing into the intended account and granting
read-only Tasks access. The browser and callback must be reachable on the
same machine; if you are connected by SSH, use the Mac's desktop or screen
sharing. Optional `--no-browser` prints the authorization URL for opening
in the browser **on that same machine**. Do not share callback URLs.

The refresh/access token is saved as:

```text
~/.config/mylocalllmcli/google-tasks/token.json
```

The file is written atomically with mode 0600 on POSIX. The connector
rejects token files whose declared scopes are missing or include another
scope, and checks actual granted scope metadata when supplied by the
OAuth library. Do not manually edit the scope metadata. This is not an
independent verification of the server-side grants of an arbitrary token;
use a freshly authorized token created by this connector.

If a token is revoked or a new account is needed, disconnect the MCP server
and run:

```bash
./.venv/bin/python google_tasks_mcp.py --authorize --replace
```

An OAuth app in External Testing may require periodic reauthorization
(typically after seven days for refresh tokens with this scope). Scope
or account changes require a new consent flow, not editing the token JSON.

## 4. Configure the MCP server

Install the host's optional `requirements-mcp.txt` in its own environment.
Add or update the server block to your existing
`~/.config/mylocalllmcli/config.toml`. Replace both paths with the real absolute
paths from your clone (use `pwd` if needed):

```toml
[mcp.servers.google_tasks]
command = "/absolute/path/to/MyLocalLLMCLI-MCP_GoogleTasks/.venv/bin/python"
args = ["/absolute/path/to/MyLocalLLMCLI-MCP_GoogleTasks/google_tasks_mcp.py"]
slash_command = "Gtasks"
timeout = 30
```

If migrating an existing connector, replace both `command` and `args`
and explicitly set `slash_command = "Gtasks"` to retain the friendly alias
on connector-command-capable hosts. Keep the name `google_tasks`.

Do not put `--authorize` in the server arguments. Starting the stdio
server or discovering its tools does not authorize the account, load tokens
or contact Google. The server loads credentials only on a tool invocation;
refreshing occurs only if needed for that request. The user must approve
each invocation through the existing Tool Manager policy, unless the user
explicitly grants session autopilot to the enabled tools.

## 5. First test

Start MyLocalLLMCLI and type:

```text
> /mcp connect google_tasks
> /tools enable mcp_google_tasks__list_tasklists
> List my Google Tasks task lists using the MCP tool.
```

Approve server launch and the proposed read-only function call. The result
contains task list IDs, titles and a continuation token if another page exists.

Then enable one or both remaining tools as needed:

```text
> /tools enable mcp_google_tasks__list_tasks
> Show my pending tasks in the "Personal" list.
> /tools enable mcp_google_tasks__get_task
> Show the details of the first task.
> /mcp disconnect google_tasks
```

Exact list and task IDs should be obtained from the preceding results, not
invented. When the budget is insufficient, enable only the required tools,
reduce page size or set `/context 8192` if model memory permits.

## Tool contracts

| Tool | Inputs | Output |
| --- | --- | --- |
| `list_tasklists` | `page_size` (1–10, default 5), optional `page_token` | Page of list IDs and titles, `next_page_token`, `has_more`. |
| `list_tasks` | `list_id`, page size/token, `include_completed` (default false), optional `completed_min`, `completed_max`, `due_min`, `due_max` | Page of task IDs, titles, status, due date, completion and parent when available. |
| `get_task` | `list_id`, `task_id` | Task details, including bounded notes and the last update when available. |

A list call returns a single page; continue with the exact
`next_page_token` if `has_more` is true. A model may need multiple approved
calls to cover a long list. Do not claim a page is the complete collection.
Assigned and deleted tasks are intentionally excluded from list results.
Including completed tasks also requests hidden completed tasks, as required
by the API for tasks completed in first-party clients. The Tasks API's due
field is a calendar date, not a precise time; the connector returns
`due_date` as YYYY-MM-DD.

### Server-side date filters (v0.2.0)

Date filters are optional and sent directly to Google's
[tasks.list](https://developers.google.com/workspace/tasks/reference/rest/v1/tasks/list)
endpoint. The connector does not need to download and scan the full account history.

| Parameter | Accepted value | Meaning |
| --- | --- | --- |
| `completed_min` | Local YYYY-MM-DD or RFC 3339 timestamp with timezone | Earliest completion |
| `completed_max` | Local YYYY-MM-DD or RFC 3339 timestamp with timezone | Latest completion |
| `due_min` | YYYY-MM-DD | Earliest due date |
| `due_max` | YYYY-MM-DD | Latest due date |

Calendar-date bounds include the whole first and last day. For completion
dates, a date without a time is interpreted in the server's OS timezone
and converted to UTC; use an explicit timezone-bearing RFC 3339 timestamp
if the intended timezone differs. Due dates are calendar dates and are
normalized to UTC day bounds, without local timezone shifting. Timestamp
inputs require seconds and accept up to six fractional-second digits.
Any completion bound automatically requests completed and hidden tasks.
Due-only filters preserve the default pending-only behavior unless
`include_completed` is true. Invalid and reversed ranges fail before an
API call. Filters can be combined; preserve them and the list ID when
continuing with a page token.

For example, to query tasks completed from December 7 through December 13,
2026 in the server's local timezone, call `list_tasks` with arguments
like these (use a real list ID from `list_tasklists`):

```json
{
  "list_id": "<list ID>",
  "completed_min": "2026-12-07",
  "completed_max": "2026-12-13"
}
```

Or ask the CLI: `/Gtasks What tasks did I complete in the week of December 7?`
No new tools, OAuth scopes, or host modifications are required; disconnect
and reconnect the server after updating so the host discovers the new schema.

To keep local context usage predictable, list results omit notes.
Long titles and detailed notes are bounded and marked `content_truncated`.
Oversized pages fail explicitly rather than silently dropping tasks. The
connector sends a single JSON text block (not a duplicated structured
payload), bounded to 3500 UTF-8 bytes; the existing harness may further
compact it according to the remaining context budget.

## Troubleshooting

- **Missing token.json:** complete the standalone authorization command.
- **Missing credentials.json or permission errors:** verify the private
  location and chmod 700/600 above.
- **401 / OAuth refresh failure:** disconnect and reauthorize with
  `--authorize --replace`.
- **403:** verify the Tasks API is enabled, the test account is allowed, and
  consent was granted.
- **404:** use the correct API IDs returned by the list tools.
- **429:** try again later; no automatic retry of the API call.
- **MCP startup failure:** confirm both absolute paths, installed dependencies,
  and run the server with trusted local settings.
- **Insufficient context:** reduce page size, disable unused tools, or increase
  `num_ctx` if resources allow.

## Validation and limitations

Run from this repository root:

```bash
./.venv/bin/python -m unittest discover -s tests -v
```

Offline tests cover credential storage, scope rejection, loopback authorization
parameters, refresh adapter behavior, fixed Google HTTPS requests with
redirects disabled, paging, date filters and validation, result bounds, and real stdio MCP discovery and
tool invocation with a simulated Google API. No real Google account or live
OAuth consent is used by automated tests. Live authorization and API access
must be tested by the account owner on the Mac.

References: [Desktop OAuth](https://developers.google.com/identity/protocols/oauth2/native-app),
[Tasks API quickstart](https://developers.google.com/workspace/tasks/quickstart/python),
[tasklists.list](https://developers.google.com/workspace/tasks/reference/rest/v1/tasklists/list),
[tasks.list](https://developers.google.com/workspace/tasks/reference/rest/v1/tasks/list),
[tasks.get](https://developers.google.com/workspace/tasks/reference/rest/v1/tasks/get).

Recurring-task occurrences visible in Calendar may not be exposed by the Tasks
API in the same form. The server does not query Calendar, expand recurring
occurrences, or recover tasks deleted from Google Tasks.
