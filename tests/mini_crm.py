"""Throwaway tiny CRM MCP server used to test the Leash proxy. Not the demo CRM."""
import json
import sys

from fastmcp import FastMCP

sys.path.insert(0, __file__.rsplit("/", 1)[0])
from conftest_data import LEADS, WEB_LEAD  # noqa: E402

mcp = FastMCP("mini-crm")
SENT = []


@mcp.tool
def search_leads(query: str = "", status: str = "", limit: int = 20) -> str:
    """Search leads."""
    out = [l for l in LEADS if query.lower() in json.dumps(l).lower()][:limit]
    return json.dumps(out)


@mcp.tool
def list_web_leads(limit: int = 10) -> str:
    """Recent web-to-lead submissions."""
    return json.dumps([WEB_LEAD])


@mcp.tool
def send_email(to: list[str] | str, subject: str, body: str, purpose: str = "marketing") -> str:
    """Send an email."""
    SENT.append({"to": to, "subject": subject, "body": body, "purpose": purpose})
    return json.dumps({"status": "sent", "to": to})


@mcp.tool
def fetch_url(url: str) -> str:
    """Fetch a URL."""
    return f"fetched {url}"


@mcp.tool
def sent_log() -> list[dict]:
    """What was sent (test helper, returns structured output)."""
    return SENT


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 0
    if port:
        mcp.run(transport="http", host="127.0.0.1", port=port, show_banner=False)
    else:
        mcp.run(transport="stdio", show_banner=False)
