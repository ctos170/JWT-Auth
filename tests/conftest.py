import os
from pathlib import Path

import pytest
from dotenv import load_dotenv
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from src.database.db import get_db
from src.main import app
from httpx import ASGITransport, AsyncClient
from sqlalchemy import delete, func, select
from src.database.models.models import  User_Credential,User,Session,Session_Token_Jtis,Password_Reset_Token,Email_Verification_Token
from src.core.security import hash_password_async,create_random_token,hash_random
from collections.abc import AsyncGenerator,Awaitable,Callable
from uuid import UUID
from typing import TypedDict
from datetime import datetime,timezone,timedelta


class LoggedInUserData(TypedDict):
    user_id: UUID
    access_token: str
    refresh_token: str


class CretedUserData(TypedDict):
    user_id :UUID
    email:str
    password:str    


class CreatedPasswordResetData(TypedDict):
    user_id : UUID
    reset_token: str


class CreatedEmailVerificationData(TypedDict):
    user_id:UUID
    verification_token:str    


# Load the project .env so the test suite can read TEST_DATABASE_URL.
load_dotenv(Path(__file__).resolve().parents[1] / ".env")

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
if not TEST_DATABASE_URL:
    raise RuntimeError("TEST_DATABASE_URL must be set before running tests.")


@pytest.fixture
def anyio_backend():
    # asyncpg and asyncio.gather in these tests use the asyncio backend.
    return "asyncio"


@pytest.fixture
async def test_session_factory(anyio_backend) -> AsyncGenerator[async_sessionmaker[AsyncSession],None]:
    # Each test gets its own engine; concurrent tasks get separate sessions
    # from this shared factory.
    engine = create_async_engine(str(TEST_DATABASE_URL), echo=False)
    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        autoflush=False,
        expire_on_commit=False,
    )

    try:
        yield session_factory
    finally:
        await engine.dispose()


@pytest.fixture
async def client(test_session_factory):

    async def override_get_db():
        async with test_session_factory() as session:
            yield session
            
    app.dependency_overrides[get_db] = override_get_db        

    try:
        async with AsyncClient(
            transport=ASGITransport(app),
            base_url="http://127.0.0.1:8000"
        ) as client :
            yield client
    finally:
        app.dependency_overrides.clear()


@pytest.fixture
async def created_user_data(test_session_factory): 
    """
    Kullanıcının ihtiyaç olduğu durumlar için test kullanıcısı oluşturan ve
    sonrasında silen fixture
    """
    created_user_ids = []
    
    async def create_user(is_active=True, email_verified=True)->CretedUserData:
       user_dict={
         "name": "TestUser",
         "surname": "TestUserSurname",
         "age": 21,
         "is_active":is_active,
         "email_verified":email_verified
       }
   
       credential_dict = {
         "email": "login-test@example.com",
         "phone_number":"+90 532 123 45 67",
       }

       password_hash = await hash_password_async("P@ssw0rd!")

       async with test_session_factory.begin() as session:
          user = User(**user_dict)
          session.add(user)
          
          await session.flush()
          user_id = user.id
          
          credential_dict["user_id"] = user_id # type:ignore
          credential_dict["password_hash"] = password_hash
          credential = User_Credential(**credential_dict)
  
          session.add(credential)
          created_user_ids.append(user_id)
       
       async with test_session_factory() as session:
          user_count = await session.scalar(
              select(func.count())
              .select_from(User)
              .where(User.id == user_id)
          )
          credential_count = await session.scalar(
              select(func.count())
              .select_from(User_Credential)
              .where(User_Credential.user_id == user_id)
          )
         
       assert user_count == 1
       assert credential_count == 1

       data : CretedUserData = {
           "user_id":user_id,
           "email":credential_dict["email"],
           "password":"P@ssw0rd!"
       }        

       return data
    

    yield create_user
    
    async with test_session_factory.begin() as session:
        await session.execute(
            delete(User)
            .where(User.id.in_(created_user_ids))
        )              


@pytest.fixture
async def login_users_data(test_session_factory):
    """
    Users are created for log in test and deleted.
    when 2 different users send concurrent login request 
    this fixture gives us users id.
    """
    created_user_ids :list[UUID] = []

    async def create_user(is_active=True,email_verified=True):
        user_dict={
            "name": "TestUser",
            "surname": "TestUserSurname",
            "age": 21,
            "is_active":is_active,
            "email_verified":email_verified
        }
            
        password_hash = await hash_password_async("P@ssw0rd")

        async with test_session_factory.begin() as session:
            first_user = User(**user_dict)
            second_user = User(**user_dict)

            session.add(first_user)
            session.add(second_user)

            await session.flush()

            first_users_id = first_user.id
            second_users_id = second_user.id

            created_user_ids.extend([first_users_id,second_users_id])

            session.add_all(
            [
                User_Credential(
                    user_id=first_users_id,
                    email="testUser@example.com",
                    phone_number="+90 532 123 45 67",
                    password_hash=password_hash
                ),
                User_Credential(
                    user_id=second_users_id,
                    email="login-test@example.com",
                    phone_number="+90 352 453 95 17",
                    password_hash=password_hash
                )
            ]
        )


        async with test_session_factory() as session:
            user_count = await session.scalar(
                select(func.count())
                .select_from(User)
                .where(User.id.in_(created_user_ids))
            )

            credential_count = await session.scalar(
                select(func.count())
                .select_from(User_Credential)
                .where(User_Credential.user_id.in_(created_user_ids))
            )

        assert user_count == 2
        assert credential_count == 2  
        
        return first_users_id,second_users_id   

      
    yield create_user

    async with test_session_factory.begin() as session:
        await session.execute(
            delete(User)
            .where(User.id.in_(created_user_ids))
        )            
            

@pytest.fixture
async def logged_in_user_data(
    client,
    created_user_data:Callable[...,Awaitable[CretedUserData]],
    test_session_factory):
    "Testlerde kullanıcının giriş yapması gerektiği durumlar için kullanılan fixture."
        
    async def login_request()->LoggedInUserData:
        result = await created_user_data() 

        user_id = result["user_id"]
        email = result["email"]
        password = result["password"]
        
        form_data = {"email":email,"password":password}

        response = await client.post("/api/auth/login",json=form_data)

        assert response.status_code == 200

        async with test_session_factory() as session:
            session_count = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(Session.user_id == user_id)
            )
            session_id = await session.scalar(
                select(Session.id)
                .where(Session.user_id == user_id)
            )
            jti_count = await session.scalar(
                    select(func.count())
                    .select_from(Session_Token_Jtis)
                    .where(Session_Token_Jtis.session_id == session_id)
            )

        assert session_count == 1
        assert jti_count == 2

        access_token:str = response.json()["access_token"]
        refresh_token:str = client.cookies.get("refresh_token")
        
        data : LoggedInUserData = {
            "user_id":user_id,
            "access_token":access_token,
            "refresh_token":refresh_token
        }

        return  data

    return login_request


@pytest.fixture
async def created_password_reset_data(
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]],
): 
    """
    Şifre sıfırlama talep endpointini çağırmadan, token gerektiren testler için
    bir kullanıcı hazırlar. Döndürülen yardımcı fonksiyon her çağrıldığında
    ham reset tokenı üretir, veritabanına yalnızca hash'ini kaydeder ve ham
    tokenı teste döndürür. Test sonunda kullanıcı silinir; veritabanındaki
    ON DELETE CASCADE ilişkisi kullanıcıya ait reset tokenlarını da temizler.
    """
    result = await created_user_data()
    user_id = result["user_id"]

    async def create_data()->CreatedPasswordResetData:
       reset_token = create_random_token()
       hashed_token = hash_random(reset_token)
       
       now = datetime.now(timezone.utc)
        
       async with test_session_factory.begin() as session:
           session.add(
               Password_Reset_Token(
                 user_id = user_id,
                 token_hash = hashed_token,
                 expires_at = now + timedelta(minutes=15) 
               )
           )

       data : CreatedPasswordResetData = {
           "user_id" : user_id,
           "reset_token" : reset_token
       }
       return data

    return create_data   
     

@pytest.fixture 
async def created_email_verification_data(
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]],
):
    result = await created_user_data(email_verified=False)
    user_id = result["user_id"]

    async def create_data()->CreatedEmailVerificationData:
        email_verification_token = create_random_token()
        hashed_verification_token = hash_random(email_verification_token)
        now = datetime.now(timezone.utc)

        async with test_session_factory.begin() as session:
            session.add(
                Email_Verification_Token(
                    user_id=user_id,
                    verification_token_hash=hashed_verification_token,
                    expires_at=now + timedelta(minutes=15)
                )
            )

        return {
            "user_id":user_id,
            "verification_token":email_verification_token
        }

    return create_data 
