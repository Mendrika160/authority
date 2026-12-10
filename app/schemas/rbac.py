from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.common import ORMModel, UpdateModel

PERMISSION_PATTERN = r"^(\*|[a-z_]+:[a-z_*]+)$"

PermissionName = Annotated[str, Field(pattern=PERMISSION_PATTERN, max_length=100)]
RoleName = Annotated[str, Field(min_length=1, max_length=100)]


class Described(BaseModel):
    description: str | None = None


class DescribedUpdate(UpdateModel, Described):
    nullable = frozenset({"description"})


class PermissionCreate(Described):
    name: PermissionName


class PermissionUpdate(DescribedUpdate):
    name: PermissionName | None = None


class PermissionRead(ORMModel, Described):
    id: UUID
    name: str


class RoleCreate(Described):
    name: RoleName


class RoleUpdate(DescribedUpdate):
    name: RoleName | None = None


class RoleRead(ORMModel, Described):
    id: UUID
    name: str
    permissions: list[PermissionRead] = []


class IdsPayload(BaseModel):
    ids: list[UUID]
