from app.api.crud import add_assignment_routes, crud_router
from app.api.deps import get_user_service
from app.schemas.user import UserCreate, UserRead, UserUpdate

router = crud_router(
    "/users", ["users"], get_user_service, UserCreate, UserUpdate, UserRead, "user"
)
add_assignment_routes(router, get_user_service, UserRead, "user", "roles")
