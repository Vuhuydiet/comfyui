import asyncio
from pathlib import Path

from aiohttp import web


DOCUMENT_PATHS = frozenset({"/", "/auth/login.html", "/auth/account"})
UI_DIRECTORY = Path(__file__).with_name("gateway_ui")
WORKSPACE_ASSETS = (
    '<link rel="stylesheet" href="/auth/ui/workspace.css">'
    '<script defer src="/auth/ui/workspace.js"></script>'
)


async def workspace_response(index):
    try:
        html = await asyncio.to_thread(Path(index).read_text, encoding="utf-8")
    except FileNotFoundError as error:
        raise web.HTTPNotFound() from error

    head, closing_tag, rest = html.partition("</head>")
    return web.Response(text=head + WORKSPACE_ASSETS + closing_tag + rest, content_type="text/html")


def add_routes(routes):
    @routes.get("/auth/account")
    async def account(request):
        return web.FileResponse(UI_DIRECTORY / "account.html", headers={"X-Frame-Options": "SAMEORIGIN"})

    @routes.get(r"/auth/ui/{asset:(account|workspace)\.(css|js)}")
    async def asset(request):
        return web.FileResponse(UI_DIRECTORY / request.match_info["asset"])
