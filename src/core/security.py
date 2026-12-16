from pwdlib import PasswordHash
import jwt
from .config import settings
from uuid import uuid4
from datetime import datetime, timedelta, timezone
from typing import Any
from fastapi.exceptions import HTTPException
from fastapi import status
import asyncio
from secrets import token_urlsafe
from hashlib import sha256

password_hash = PasswordHash.recommended()


async def hash_password_async(passsword:str) :
   return await asyncio.to_thread(password_hash.hash,passsword)


async def verify_password_async(password:str,hashed_password:str):
    return await asyncio.to_thread(password_hash.verify,password,hashed_password)


def create_random_uuid():
    return str(uuid4())


def create_random_token():
    return token_urlsafe(32)


def hash_random(value:str):
    return sha256(value.encode("utf-8")).hexdigest()


def create_access_token(sub:str,jti:str):
    "ACCESS TOKEN ÜRETİMİ"

    now = datetime.now(timezone.utc)
    expires = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    payload :dict[str,Any] = {
        "sub":sub,
        "jti" : jti,
        "iat": now,
        "type" : "access",
        "exp" : expires
    }
    
    encoded_jwt = jwt.encode(payload,settings.SECRET_KEY,algorithm=settings.ALGORITHM)
    return encoded_jwt
    

def create_refresh_token(sub:str,jti:str):
    now = datetime.now(timezone.utc)
    expires = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    payload : dict[str,Any] = {
        "sub":sub,
        "jti" : jti,
        "iat": now,
        "type" : "refresh",
        "exp" : expires
    }

    encoded_jwt = jwt.encode(payload,settings.SECRET_KEY,algorithm=settings.ALGORITHM)
    return encoded_jwt


def verify_token(token:str,type:str):
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=settings.ALGORITHM
        )

        token_type = payload.get("type")
        if token_type != type:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Geçersiz token türü. '{type}' bekleniyordu ama '{token_type}' geldi."
            )
            
        return payload

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token süresi dolmuş. Lütfen tekrar giriş yapın veya token'ı yenileyin."
        )
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Geçersiz veya işlenemeyen token."
        )