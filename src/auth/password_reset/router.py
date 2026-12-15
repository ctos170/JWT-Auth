from fastapi import APIRouter,Depends,status,Body,BackgroundTasks,Query,Request
from src.database.db import get_db
from sqlalchemy.ext.asyncio import AsyncSession
from fastapi.responses import JSONResponse
from src.core.config import settings
from typing import Any,Annotated
from pydantic import EmailStr
from src.auth.password_reset import service
from .schemas import Reset_Password_Request
from src.core.limiter import limiter



router = APIRouter()

GetDb = Annotated[AsyncSession,Depends(get_db)]


@router.post("/forgot-password",status_code=status.HTTP_200_OK,summary="Şifre sıfırlama talebi")
@limiter.limit("3/hour")
async def password_reset_request(
    request: Request,
    background_tasks:BackgroundTasks,
    session:GetDb,
    email:EmailStr=Body(embed=True,examples=["abc@gmail.com"])
    ):

    result = await service.password_reset_request(email,background_tasks,session)

    return JSONResponse(
        content=result
    )    


@router.post("/reset-password",status_code=status.HTTP_200_OK,summary="Şifre sıfırlama.Yenisini belirleme.")
@limiter.limit("5/minute")
async def reset_user_password(request: Request,form_data:Reset_Password_Request,session:GetDb):

      result = await service.reset_user_password(form_data,session)       

      return JSONResponse(
           content=result
      )      























