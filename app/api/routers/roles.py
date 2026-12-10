from app.api.crud import add_assignment_routes, crud_router
from app.api.deps import get_role_service
from app.schemas.rbac import RoleCreate, RoleRead, RoleUpdate

router = crud_router(
    "/roles", ["roles"], get_role_service, RoleCreate, RoleUpdate, RoleRead, "role"
)
add_assignment_routes(router, get_role_service, RoleRead, "role", "permissions")
