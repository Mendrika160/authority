from collections.abc import Sequence

from app.models import Permission, Role
from app.repositories.rbac import PermissionRepository
from app.schemas.rbac import PermissionCreate, PermissionUpdate, RoleCreate, RoleUpdate
from app.services.base import BaseService
from app.services.policy import WILDCARD, Actor, require_covered, require_superuser


class PermissionService(BaseService[Permission, PermissionCreate, PermissionUpdate]):
    label = "permission"

    async def authorize_write(
        self,
        actor: Actor,
        obj: Permission | None,
        data: PermissionCreate | PermissionUpdate | None,
    ) -> None:
        names = {obj.name if obj else None, getattr(data, "name", None)}
        if WILDCARD in names:
            require_superuser(actor, "Only a superuser may manage the wildcard permission")


class RoleService(BaseService[Role, RoleCreate, RoleUpdate]):
    label = "role"
    relations = {"permissions": (PermissionRepository, "permission")}

    async def authorize_related(
        self, actor: Actor, obj: Role, attr: str, granted: Sequence[Permission]
    ) -> None:
        require_covered(
            actor, [permission.name for permission in granted], "Cannot grant permissions you lack"
        )
