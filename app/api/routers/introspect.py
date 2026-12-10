from fastapi import APIRouter, Depends

from app.api.deps import get_auth_service
from app.schemas.auth import IntrospectRequest, IntrospectResponse
from app.services.auth import AuthService

router = APIRouter(tags=["introspect"])


@router.post("/introspect", response_model=IntrospectResponse)
async def introspect(data: IntrospectRequest, service: AuthService = Depends(get_auth_service)):
    return await service.introspect(data.token)
