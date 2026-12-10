from collections.abc import Callable
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Response, status
from pydantic import BaseModel

from app.api.deps import Principal, require_permission
from app.schemas.common import Page
from app.schemas.rbac import IdsPayload


def crud_router(
    prefix: str,
    tags: list[str],
    service_dep: Callable,
    create_schema: type[BaseModel],
    update_schema: type[BaseModel],
    read_schema: type[BaseModel],
    permission_prefix: str,
) -> APIRouter:
    router = APIRouter(prefix=prefix, tags=tags)
    read_guard = [Depends(require_permission(f"{permission_prefix}:read"))]
    write_guard = Depends(require_permission(f"{permission_prefix}:write"))

    @router.get("", response_model=Page[read_schema], dependencies=read_guard)
    async def list_items(
        offset: int = Query(0, ge=0),
        limit: int = Query(50, ge=1, le=200),
        service=Depends(service_dep),
    ):
        items, total = await service.list(offset, limit)
        return Page(items=items, total=total, offset=offset, limit=limit)

    @router.get("/{item_id}", response_model=read_schema, dependencies=read_guard)
    async def get_item(item_id: UUID, service=Depends(service_dep)):
        return await service.get(item_id)

    @router.post(
        "",
        response_model=read_schema,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_item(
        data: create_schema, service=Depends(service_dep), actor: Principal = write_guard
    ):
        return await service.create(data, actor)

    @router.patch("/{item_id}", response_model=read_schema)
    async def update_item(
        item_id: UUID,
        data: update_schema,
        service=Depends(service_dep),
        actor: Principal = write_guard,
    ):
        return await service.update(item_id, data, actor)

    @router.delete("/{item_id}", status_code=status.HTTP_204_NO_CONTENT)
    async def delete_item(
        item_id: UUID, service=Depends(service_dep), actor: Principal = write_guard
    ):
        await service.delete(item_id, actor)
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return router


def add_assignment_routes(
    router: APIRouter,
    service_dep: Callable,
    read_schema: type[BaseModel],
    permission_prefix: str,
    attr: str,
) -> None:
    write_guard = Depends(require_permission(f"{permission_prefix}:write"))
    path = f"/{{item_id}}/{attr}"

    @router.put(path, response_model=read_schema)
    async def replace(
        item_id: UUID,
        payload: IdsPayload,
        service=Depends(service_dep),
        actor: Principal = write_guard,
    ):
        return await service.set_related(item_id, attr, payload.ids, actor)

    @router.post(f"{path}/{{related_id}}", response_model=read_schema)
    async def add(
        item_id: UUID,
        related_id: UUID,
        service=Depends(service_dep),
        actor: Principal = write_guard,
    ):
        return await service.add_related(item_id, attr, related_id, actor)

    @router.delete(f"{path}/{{related_id}}", response_model=read_schema)
    async def remove(
        item_id: UUID,
        related_id: UUID,
        service=Depends(service_dep),
        actor: Principal = write_guard,
    ):
        return await service.remove_related(item_id, attr, related_id, actor)
