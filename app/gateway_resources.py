"""File grants at the gateway and the private file API behind each worker socket."""

import asyncio
import os
import tempfile
from pathlib import Path

from aiohttp import web
from yarl import URL

import folder_paths
from app.auth import AUTH_USER_KEY, RESOURCE_KINDS, resource_key


def output_resource(item):
    if not isinstance(item, dict):
        return None
    kind, filename, subfolder = item.get("type"), item.get("filename"), item.get("subfolder", "")
    if kind not in ("output", "temp", "input") or not isinstance(filename, str) or not filename:
        return None
    if not isinstance(subfolder, str):
        return None
    name = f"{subfolder}/{filename}" if subfolder else filename
    try:
        resource_key(kind, name)
    except ValueError:
        return None
    return kind, name


def job_output_items(job):
    for node in job.get("outputs", {}).values():
        if isinstance(node, dict):
            for items in node.values():
                if isinstance(items, list):
                    yield from items


def set_job_output_urls(job):
    # Media cards and list rows both carry their file URL in the native drag payload.
    for item in (job.get("preview_output"), *job_output_items(job)):
        resource = output_resource(item)
        if resource:
            kind, name = resource
            subfolder, _, filename = name.rpartition("/")
            url = str(URL("/api/view").with_query(job_id=job["id"], type=kind, filename=filename, subfolder=subfolder))
            item.update(url=url, previewUrl=url)


def file_target(directory, kind, name):
    root = Path(directory).resolve()
    try:
        key = resource_key(kind, name)
        path = (root / name).resolve()
    except (ValueError, OSError, RuntimeError) as error:
        raise web.HTTPBadRequest(text="Invalid resource path") from error
    if not path.is_relative_to(root) or path == root or path != root / name:
        raise web.HTTPForbidden(text="Invalid resource path")
    return key, path


def list_files(directory):
    files = []
    for parent, directories, filenames in os.walk(directory, followlinks=False):
        directories[:] = sorted(name for name in directories if not (Path(parent) / name).is_symlink())
        for name in sorted(filenames):
            path = Path(parent) / name
            if path.is_file() and not path.is_symlink():
                files.append(path.relative_to(directory).as_posix())
                if len(files) >= 10000:
                    return web.json_response({"files": files, "truncated": True})
    return web.json_response({"files": files})


async def serve_file(request, path):
    if request.method == "PUT":
        body = await request.read()
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, staging = tempfile.mkstemp(dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(body)
            os.replace(staging, path)
        finally:
            Path(staging).unlink(missing_ok=True)
        return web.Response(status=204)
    if not path.is_file():
        raise web.HTTPNotFound(text="File does not exist")
    if request.method == "DELETE":
        path.unlink()
        return web.Response(status=204)
    # Serve the exact granted file. FileResponse may select a sibling .gz or
    # .br file based on the client's Accept-Encoding header.
    with path.open("rb") as stream:
        response = web.StreamResponse(headers={
            "Content-Type": "application/octet-stream",
            "Content-Disposition": "attachment",
            "Content-Length": str(os.fstat(stream.fileno()).st_size),
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        })
        await response.prepare(request)
        if request.method != "HEAD":
            while chunk := await asyncio.to_thread(stream.read, 65536):
                await response.write(chunk)
        return response


def add_worker_resource_routes(routes):
    def directory(kind):
        if kind not in RESOURCE_KINDS or kind == "userdata":
            raise web.HTTPNotFound()
        return Path(folder_paths.get_directory_by_type(kind))

    @routes.get("/worker/files/{kind}")
    async def list_worker_files(request):
        return list_files(directory(request.match_info["kind"]))

    @routes.get("/worker/files/{kind}/{name:.+}")
    @routes.put("/worker/files/{kind}/{name:.+}")
    @routes.delete("/worker/files/{kind}/{name:.+}")
    async def worker_file(request):
        kind = request.match_info["kind"]
        _, path = file_target(directory(kind), kind, request.match_info["name"])
        return await serve_file(request, path)


def add_gateway_resource_routes(routes, auth, user_manager, proxy):
    def authorize(request, owner, key=None):
        principal = request.get(AUTH_USER_KEY)
        username = principal["username"] if principal else None
        is_owner_or_admin = principal and (username == owner or principal["is_admin"])
        permission = "read" if request.method in {"GET", "HEAD"} else "write"
        if not is_owner_or_admin and (key is None or not auth.has_grant(key, owner, username, permission)):
            if not principal:
                raise web.HTTPUnauthorized(text="Authentication required")
            raise web.HTTPForbidden(text="No grant for this resource")
        if not auth.account_exists(owner):
            raise web.HTTPNotFound(text="Unknown account")

    @routes.get("/auth/resources/{owner}/{kind}")
    async def list_resources(request):
        owner, kind = request.match_info["owner"], request.match_info["kind"]
        authorize(request, owner)
        if kind not in RESOURCE_KINDS:
            raise web.HTTPNotFound()
        if kind == "userdata":
            return list_files(user_manager.authenticated_profile_directory(owner))
        return await proxy(request, f"/worker/files/{kind}", owner=owner, pass_query=False)

    @routes.get("/auth/resources/{owner}/{kind}/{name:.+}")
    @routes.put("/auth/resources/{owner}/{kind}/{name:.+}")
    @routes.delete("/auth/resources/{owner}/{kind}/{name:.+}")
    async def access_resource(request):
        owner, kind, name = (request.match_info[key] for key in ("owner", "kind", "name"))
        try:
            key = resource_key(kind, name)
        except ValueError as error:
            raise web.HTTPBadRequest(text=str(error)) from error
        authorize(request, owner, key)
        if kind == "userdata":
            _, path = file_target(user_manager.authenticated_profile_directory(owner), kind, name)
            return await serve_file(request, path)
        path = URL.build(path=f"/worker/files/{kind}/{name}").raw_path
        return await proxy(request, path, owner=owner, pass_query=False, download=True)

    access_resource.gateway_public_resource = True
