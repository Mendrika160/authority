from fastapi import APIRouter

from app.api.routers import auth, health, introspect, jwks, permissions, roles, users

api_router = APIRouter()
for module in (auth, introspect, jwks, health, users, roles, permissions):
    api_router.include_router(module.router)
