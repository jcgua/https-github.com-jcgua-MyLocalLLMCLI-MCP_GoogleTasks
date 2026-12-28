"""Launch a Google Tasks MCP server, or authorize it explicitly from a shell."""

import argparse
import sys
from typing import Annotated

from google_tasks.auth import ConnectorError, TokenStore, authorize
from google_tasks.client import GoogleTasksClient, _bounded_json


def create_server(client_factory=GoogleTasksClient):
    from mcp.server.fastmcp import FastMCP
    from mcp.types import ToolAnnotations
    from pydantic import Field

    PageSize = Annotated[int, Field(ge=1, le=10)]
    PageToken = Annotated[str, Field(min_length=1, max_length=1024)] | None
    ItemID = Annotated[str, Field(min_length=1, max_length=512)]
    CompletedMin = Annotated[str, Field(min_length=10, max_length=32,
        description="Earliest completion: local YYYY-MM-DD or RFC3339 timestamp with timezone.")] | None
    CompletedMax = Annotated[str, Field(min_length=10, max_length=32,
        description="Latest completion: local YYYY-MM-DD (whole day) or RFC3339 timestamp with timezone.")] | None
    DueMin = Annotated[str, Field(min_length=10, max_length=10,
        description="Earliest due date, YYYY-MM-DD.")] | None
    DueMax = Annotated[str, Field(min_length=10, max_length=10,
        description="Latest due date, inclusive YYYY-MM-DD.")] | None

    app = FastMCP("Google Tasks (read-only)")
    annotations = ToolAnnotations(readOnlyHint=True, openWorldHint=True,
                                  destructiveHint=False, idempotentHint=True)

    # Compact JSON is returned in a single text block. The MCP host otherwise
    # receives text and a duplicate structured payload in its context budget.
    @app.tool(annotations=annotations, structured_output=False)
    def list_tasklists(page_size: PageSize = 5, page_token: PageToken = None) -> str:
        """List Google task-list IDs and titles (1–10 per page). Use next_page_token to continue."""
        return _bounded_json(client_factory().list_tasklists(page_size, page_token))

    @app.tool(annotations=annotations, structured_output=False)
    def list_tasks(list_id: ItemID, page_size: PageSize = 5, page_token: PageToken = None,
                   include_completed: bool = False, completed_min: CompletedMin = None,
                   completed_max: CompletedMax = None, due_min: DueMin = None,
                   due_max: DueMax = None) -> str:
        """List tasks by list ID with status, due and completion dates. Filter on Google using completed_min/max (automatically includes completed and hidden tasks) or due_min/max. Pending by default. Reuse filters with next_page_token."""
        return _bounded_json(client_factory().list_tasks(
            list_id, page_size, page_token, include_completed, completed_min=completed_min,
            completed_max=completed_max, due_min=due_min, due_max=due_max))

    @app.tool(annotations=annotations, structured_output=False)
    def get_task(list_id: ItemID, task_id: ItemID) -> str:
        """Read task details, including notes, using exact IDs from the list results."""
        return _bounded_json(client_factory().get_task(list_id, task_id))

    return app


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--authorize", action="store_true", help="Authorize the read-only Google Tasks scope in a browser")
    parser.add_argument("--replace", action="store_true", help="Replace an existing local token after authorization")
    parser.add_argument("--no-browser", action="store_true", help="Print the authorization URL instead of opening the local browser")
    args = parser.parse_args(argv)
    if not args.authorize and (args.replace or args.no_browser):
        parser.error("--replace and --no-browser require --authorize")
    try:
        if args.authorize:
            authorize(TokenStore(), replace=args.replace, open_browser=not args.no_browser)
            print("Google Tasks read-only authorization saved locally. You can now connect the MCP server.")
        else:
            create_server().run(transport="stdio")
    except ConnectorError as exc:
        print(f"Google Tasks: {exc}", file=sys.stderr)
        return 1
    except ImportError:
        print("Install requirements.txt in the server virtual environment.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
