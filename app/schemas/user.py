from uuid import UUID

from pydantic import BaseModel, EmailStr

from app.schemas.common import ORMModel, Password, UpdateModel
from app.schemas.rbac import RoleRead


class UserCreate(BaseModel):
    email: EmailStr
    password: Password
    is_active: bool = True


class UserUpdate(UpdateModel):
    email: EmailStr | None = None
    password: Password | None = None
    is_active: bool | None = None


class UserRead(ORMModel):
    id: UUID
    email: str
    is_active: bool
    roles: list[RoleRead] = []
