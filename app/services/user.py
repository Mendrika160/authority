from collections.abc import Sequence
from typing import Any

from app.core.security import hash_password
from app.models import Role, User
from app.repositories.rbac import RoleRepository
from app.schemas.user import UserCreate, UserUpdate
from app.services.base import BaseService
from app.services.policy import (
    Actor,
    forbid_self,
    is_superuser,
    require_covered,
    require_superuser,
    role_requirements,
)


class UserService(BaseService[User, UserCreate, UserUpdate]):
    label = "user"
    relations = {"roles": (RoleRepository, "role")}

    def create_values(self, data: UserCreate) -> dict[str, Any]:
        values = data.model_dump(exclude={"password"})
        values["password_hash"] = hash_password(data.password)
        return values

    def update_values(self, data: UserUpdate) -> dict[str, Any]:
        values = data.model_dump(exclude_unset=True, exclude={"password"})
        if data.password is not None:
            values["password_hash"] = hash_password(data.password)
        return values

    @staticmethod
    def holds_superuser(user: User) -> bool:
        return is_superuser({p.name for role in user.roles for p in role.permissions})

    async def authorize_write(self, actor: Actor, obj: User | None, data: Any) -> None:
        if obj is not None and self.holds_superuser(obj):
            require_superuser(actor, "Only a superuser may modify a superuser")

    async def authorize_related(
        self, actor: Actor, obj: User, attr: str, granted: Sequence[Role]
    ) -> None:
        forbid_self(actor, obj.id, "Cannot change your own roles")
        await self.authorize_write(actor, obj, None)
        for role in granted:
            require_covered(actor, role_requirements(role), f"Cannot grant role {role.name}")
