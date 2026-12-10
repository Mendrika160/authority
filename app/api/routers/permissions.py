from app.api.crud import crud_router
from app.api.deps import get_permission_service
from app.schemas.rbac import PermissionCreate, PermissionRead, PermissionUpdate

router = crud_router(
    "/permissions",
    ["permissions"],
    get_permission_service,
    PermissionCreate,
    PermissionUpdate,
    PermissionRead,
    "permission",
)
