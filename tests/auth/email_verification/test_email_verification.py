import pytest
import asyncio
from sqlalchemy import delete, func, select,update
from src.database.models.models import Email_Verification_Token,User,User_Credential
from collections.abc import Awaitable, Callable
from conftest import CretedUserData
from datetime import datetime,timezone,timedelta
from conftest import CreatedEmailVerificationData
from src.core.security import create_random_token

pytestmark = pytest.mark.anyio


async def test_successful_email_verification_request(
    client,
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]]
):

    """
     Başarılı eposta doğrulama bağlantısı gönderme ve
     önceki geçerli tokenlerın iptali testi.
    """

    data = await created_user_data(email_verified=False)

    user_id = data["user_id"]
    email = data["email"]

    url = "/api/auth/email-verification/resend"
    
    first_response = await client.post(
            url,
            json={"email":email}
        )
    
    async with test_session_factory() as session:
        verification_token_count_after_first_response = await session.scalar(
           select(func.count())
           .select_from(Email_Verification_Token)
           .where(
               Email_Verification_Token.user_id == user_id
            ) 
        )
        
        revoke_token_count_after_first_response = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.revoked_at.is_not(None)
            )
        )
            
    print(first_response.json())  
        
    assert first_response.status_code == 200
    assert verification_token_count_after_first_response == 1
    assert revoke_token_count_after_first_response == 0

    now = datetime.now(timezone.utc)
    
    fifteen_minutes_before = now - timedelta(minutes=15)
        
    async with test_session_factory.begin() as session:
        await session.execute(
            update(Email_Verification_Token)
            .where(Email_Verification_Token.user_id == user_id)
            .values(created_at=fifteen_minutes_before)
        )
    
    second_response = await client.post(
        url,
        json={"email":email}
    )
        
    async with test_session_factory() as session:
    
        verification_token_count_after_second_response = await session.scalar(
           select(func.count())
           .select_from(Email_Verification_Token)
           .where(
               Email_Verification_Token.user_id == user_id
            ) 
        )
        
        revoke_token_count_after_second_response = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.revoked_at.is_not(None)
            )
        )

        active_token_count_after_second_response = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.revoked_at.is_(None)
            )
        )
    
    assert second_response.status_code == 200
    assert verification_token_count_after_second_response == 2
    assert revoke_token_count_after_second_response == 1
    assert active_token_count_after_second_response == 1

    async with test_session_factory.begin() as session:
        await session.execute(
            update(Email_Verification_Token)
            .where(Email_Verification_Token.user_id == user_id)
            .values(created_at=fifteen_minutes_before)
            )
    
    third_response = await client.post(
        url,
        json={"email":email}
        )
    
    async with test_session_factory() as session:
        
        verification_token_count_after_third_response = await session.scalar(
           select(func.count())
           .select_from(Email_Verification_Token)
           .where(
               Email_Verification_Token.user_id == user_id
            ) 
        )
        
        revoke_token_count_after_third_response = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.revoked_at.is_not(None)
            )
        )

        active_token_count_after_third_response = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.revoked_at.is_(None)
            )
        )
    
    assert third_response.status_code == 200
    assert verification_token_count_after_third_response == 3
    assert revoke_token_count_after_third_response == 2
    assert active_token_count_after_third_response == 1
    

async def test_successfull_email_verification(
  client,
  test_session_factory,
  created_email_verification_data:Callable[...,Awaitable[CreatedEmailVerificationData]]      
):  
    """
     Başarılı eposta doğrulama işlemi.
     Eposta doğrulama sonrası giriş başarılı olmalı.
    """

    data = await created_email_verification_data()
    
    user_id = data["user_id"]
    token= data["verification_token"] 

    async with test_session_factory() as session:
        email_verification_state_before_req = await session.scalar(
            select(User.email_verified)
            .where(User.id == user_id)
        )

    assert email_verification_state_before_req is False

    verification_response = await client.post(
        "/api/auth/email-verification/verify",
        json={"token":token}
    )
    
    async with test_session_factory() as session:
        email_verification_state_after_req = await session.scalar(
            select(User.email_verified)
            .where(User.id == user_id)
            )

        used_token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(Email_Verification_Token.used_at.is_not(None))
        )

    print(verification_response.json()) 
    assert verification_response.status_code == 200        
    assert email_verification_state_after_req is True  
    assert used_token_count == 1


async def test_resend_verification_email_for_verified_user(
    client,
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]]
):  
    """
     Epostası zaten doğrulanmış kullanıcıya bağlantı gönderme testi.
    """
    data = await created_user_data()

    user_id = data["user_id"]
    email = data["email"]

    response = await client.post(
        "/api/auth/email-verification/resend",
        json={"email":email}
    )

    async with test_session_factory() as session:
        verification_token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(Email_Verification_Token.user_id == user_id)
        )
    
    assert response.status_code == 200
    assert verification_token_count == 0


async def test_verify_email_for_already_verified_user(
  client,
  test_session_factory,
  created_email_verification_data:Callable[...,Awaitable[CreatedEmailVerificationData]]         
):  
    """
     Eposta doğrulamada zaten epostası doğrulanmış kullanıcıyı doğrulamaya çalışmak.
    """
    data = await created_email_verification_data()

    user_id = data["user_id"]
    verification_token = data["verification_token"]

    async with test_session_factory.begin() as session:
        await session.execute(
            update(User)
            .where(User.id == user_id)
            .values(email_verified=True)
        )

        email_state_before_req = await session.scalar(
            select(User.email_verified)
            .where(User.id == user_id)
        )

    assert email_state_before_req is True

    response = await client.post(
        "/api/auth/email-verification/verify",
        json={"token":verification_token}
    )

    async with test_session_factory() as session:
        used_token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.used_at.is_not(None)
            )
        )

    print(response.json())
    assert response.status_code == 200 
    assert used_token_count == 0   


async def test_resend_email_verification_with_nonexistent_user(
  client,
  test_session_factory      
):
    email = "random-email@gmail.com"
    response = await client.post(
        "/api/auth/email-verification/resend",
        json={"email":email}
    )

    async with test_session_factory() as session:
        user_count = await session.scalar(
            select(func.count())
            .select_from(User_Credential)
            .where(User_Credential.email == email)
        )

        token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
        )

    print(response.json())  
    assert response.status_code == 200
    assert user_count == 0
    assert token_count == 0


@pytest.mark.parametrize(
    "token_state",
    ["random","used","revoked","expired"])
async def test_verify_email_with_invalid_token_states(
  client,
  test_session_factory,
  created_email_verification_data:Callable[...,Awaitable[CreatedEmailVerificationData]],  
  token_state  
):
    data = await created_email_verification_data()
    user_id = data["user_id"]
    verification_token = data["verification_token"]

    async with test_session_factory() as session:
        email_state_before_req = await session.scalar(
            select(User.email_verified)
            .where(User.id == user_id)
        )

    if token_state == "random":
        token = create_random_token()
    else:
        token = verification_token    
    
        values = {
            "used_at": None,
            "revoked_at": None,
        }
            
        if token_state == "used":
            values["used_at"] = datetime.now(timezone.utc) # type: ignore
        elif token_state == "revoked":
            values["revoked_at"] = datetime.now(timezone.utc) # type: ignore
        elif token_state == "expired":
            values["expires_at"] = datetime.now(timezone.utc) - timedelta(minutes=16)  # type: ignore
      
        async with test_session_factory.begin() as session:
            await session.execute(
                update(Email_Verification_Token)
                .where(Email_Verification_Token.user_id == user_id)
                .values(**values)
            )

    response = await client.post(
        "/api/auth/email-verification/verify",
        json={"token":token}
    )

    async with test_session_factory() as session:
        email_state_after_req = await session.scalar(
            select(User.email_verified)
            .where(User.id == user_id)
        ) 


    print(response.json())
    assert response.status_code == 400
    assert email_state_before_req == email_state_after_req # * False == False 


async def test_concurrent_resend_email_verification(
    client,
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]]
):
    data = await created_user_data(email_verified=False)

    user_id = data["user_id"]
    email = data["email"]

    async def resend_request():
        return await client.post("/api/auth/email-verification/resend",json={"email":email})

    responses = await asyncio.gather(
        resend_request(),
        resend_request(),
        resend_request(),
        return_exceptions=True 
    )

    async with test_session_factory() as session:
        verification_token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(Email_Verification_Token.user_id == user_id)
        )

        revoke_token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.revoked_at.is_not(None)
            )
        )

    assert [response.status_code  for response in responses] == [200,200,200] # type:ignore
    assert verification_token_count == 1
    assert revoke_token_count == 0



async def test_concurrent_email_verification(
  client,
  test_session_factory,
  created_email_verification_data:Callable[...,Awaitable[CreatedEmailVerificationData]],  
):
    data = await created_email_verification_data()
    user_id = data["user_id"]
    verification_token = data["verification_token"]

    async def verification_request():
        return await client.post(
            "/api/auth/email-verification/verify",
            json={"token":verification_token}
        )


    responses = await asyncio.gather(
        verification_request(),
        verification_request(),
        verification_request(),
        return_exceptions=True 
    )
    
    async with test_session_factory() as session:
        email_state = await session.scalar(
            select(User.email_verified)
            .where(User.id == user_id)
        ) 

        used_verification_token_count = await session.scalar(
            select(func.count())
            .select_from(Email_Verification_Token)
            .where(
                Email_Verification_Token.user_id == user_id,
                Email_Verification_Token.used_at.is_not(None)
            )
        )

    for response in responses:
        if not isinstance(response,BaseException):
            print(response.json())

    success_count = sum(
        1 for response in responses
        if response.status_code == 200  # type: ignore
    )

    bad_request_count = sum(
        1 for response in responses
        if response.status_code == 400 # type: ignore
    )

    assert success_count == 1
    assert bad_request_count == 2
    assert email_state is True
    assert used_verification_token_count == 1






