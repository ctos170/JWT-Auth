import asyncio
import pytest
from sqlalchemy import delete, func, select,update
from src.database.models.models import Password_Reset_Token,Token_Blacklist,Session,Session_Token_Jtis,User_Credential
from collections.abc import Awaitable, Callable
from conftest import CretedUserData,CreatedPasswordResetData
from datetime import datetime,timezone,timedelta
from src.core.security import create_random_token,hash_random

pytestmark = pytest.mark.anyio

async def test_successfull_password_reset_request(
    client,
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]]
): 
    """
     Başarılı şifre sıfırlama talebi gönderme testi.
     İlk talep olduğu için iptal edilecek token olmayacak.
    """
    data = await created_user_data()

    user_id = data['user_id'] 
    email = data["email"]

    url = "/api/auth/forgot-password"

    first_response = await client.post(
        url,
        json={"email":email}
    )

    async with test_session_factory() as session:
        reset_token_count_after_first_response = await session.scalar(
           select(func.count())
           .select_from(Password_Reset_Token)
           .where(
               Password_Reset_Token.user_id == user_id
            ) 
        )
        
        revoke_token_count_after_first_response = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
            .where(
                Password_Reset_Token.user_id == user_id,
                Password_Reset_Token.revoked_at.is_not(None)
            )
        )
        
    print(first_response.json())  
    
    assert first_response.status_code == 200
    assert reset_token_count_after_first_response == 1
    assert revoke_token_count_after_first_response == 0

    now = datetime.now(timezone.utc)
    
    fifteen_minutes_before = now - timedelta(minutes=15)
    
    async with test_session_factory.begin() as session:
        await session.execute(
            update(Password_Reset_Token)
            .where(Password_Reset_Token.user_id == user_id)
            .values(created_at=fifteen_minutes_before)
        )

    second_response = await client.post(
        url,
        json={"email":email}
    )
    
    async with test_session_factory() as session:

        reset_token_count_after_second_response = await session.scalar(
           select(func.count())
           .select_from(Password_Reset_Token)
           .where(
               Password_Reset_Token.user_id == user_id
            ) 
        )
        
        revoke_token_count_after_second_response = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
            .where(
                Password_Reset_Token.user_id == user_id,
                Password_Reset_Token.revoked_at.is_not(None)
            )
        )

        active_token_count_after_second_response = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
            .where(
                Password_Reset_Token.user_id == user_id,
                Password_Reset_Token.revoked_at.is_(None)
            )
        )

    assert second_response.status_code == 200
    assert reset_token_count_after_second_response == 2
    assert revoke_token_count_after_second_response == 1
    assert active_token_count_after_second_response == 1

    async with test_session_factory.begin() as session:
        await session.execute(
            update(Password_Reset_Token)
            .where(Password_Reset_Token.user_id == user_id)
            .values(created_at=fifteen_minutes_before)
        )

    third_response = await client.post(
        url,
        json={"email":email}
    )

    async with test_session_factory() as session:
    
        reset_token_count_after_third_response = await session.scalar(
           select(func.count())
           .select_from(Password_Reset_Token)
           .where(
               Password_Reset_Token.user_id == user_id
            ) 
        )
        
        revoke_token_count_after_third_response = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
            .where(
                Password_Reset_Token.user_id == user_id,
                Password_Reset_Token.revoked_at.is_not(None)
            )
        )

        active_token_count_after_third_response = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
            .where(
                Password_Reset_Token.user_id == user_id,
                Password_Reset_Token.revoked_at.is_(None)
            )
        )

    assert third_response.status_code == 200
    assert reset_token_count_after_third_response == 3
    assert revoke_token_count_after_third_response == 2
    assert active_token_count_after_third_response == 1


async def test_successfull_password_reset(
    client,
    test_session_factory,
    created_password_reset_data:Callable[...,Awaitable[CreatedPasswordResetData]],    
): 
    """
     Başarılı şifre sıfırlama isteği.
     Öncesinde bir oturum oluşturup şifre sıfırlama başarılı olduğunda revoke edilecek.
    """
    data = await created_password_reset_data()

    user_id = data["user_id"]
    reset_token = data["reset_token"]

    session_access_jti = ""

    try:
        
        # * Giriş isteği.
        login_url = "/api/auth/login"
        email = "login-test@example.com"
        login_response = await client.post(
            login_url ,
            json={
                "email":email,
                "password":"P@ssw0rd!"
            }
        )

        async with test_session_factory() as session:
            active_session_count_before_reset_req = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(False)
                )
            )

            session_id = await session.scalar(
                select(Session.id)
                .where(Session.user_id == user_id)
            ) 

            total_jti_count = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(Session_Token_Jtis.session_id == session_id)
            )

        print(login_response.json())   
        assert login_response.status_code == 200
        assert active_session_count_before_reset_req == 1
        assert total_jti_count == 2

        new_password = "nEwP@ssw0rd!"
        password_reset_response = await client.post(
            "/api/auth/reset-password",
            json={"password":new_password,"token":reset_token}
        )

        async with test_session_factory() as session:
            used_token_count = await session.scalar(
                select(func.count())
                .select_from(Password_Reset_Token)
                .where(
                    Password_Reset_Token.user_id == user_id,
                    Password_Reset_Token.used_at.is_not(None)
                )
            )

            active_session_count_after_reset_req = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(False)
                )
            )

            access_jti = await session.scalar(
                select(Session_Token_Jtis.jti)
                .where(
                    Session_Token_Jtis.session_id == session_id,
                    Session_Token_Jtis.token_type == "access"
                )
            )
            
            session_access_jti = access_jti 
            
            blacklisted_count = await session.scalar(
                select(func.count())
                .select_from(Token_Blacklist)
                .where(Token_Blacklist.jti == access_jti)
            )  

        print(password_reset_response.json())
        assert password_reset_response.status_code == 200
        assert used_token_count == 1
        assert active_session_count_after_reset_req == 0
        assert blacklisted_count == 1


        login_after_reset_req = await client.post(
           login_url,
           json={
               "email":email,
               "password":new_password
           }
        )

        async with test_session_factory() as session:
            total_session_count= await session.scalar(
              select(func.count())
              .select_from(Session)
              .where(Session.user_id == user_id)
            )   

            result = await session.scalars(
                select(Session.id)
                .where(Session.user_id == user_id)
            )
            session_ids = result.all()

            total_jti_after_reset_req = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(
                    Session_Token_Jtis.session_id.in_(session_ids)
                )
            ) 

        assert login_after_reset_req.status_code == 200
        assert total_session_count == 2
        assert total_jti_after_reset_req == 4
        print(login_after_reset_req.json())
        
    finally:
         async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti == session_access_jti)
         )


async def test_password_reset_request_with_nonexistent_user(
    client,
    test_session_factory
    ):
    """
     Şifre sıfırlama epostası gönderilirken olmayan kullanıcı testi.
     Dönen cevap kullanıcının varlığını açığa çıkarmamalı.
    """
    email = "random-email@gmail.com"
    response = await client.post(
        "/api/auth/forgot-password",
        json={"email":email}
    )

    async with test_session_factory() as session:
        reset_token_count = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
        )
 
        revoke_token_count = await session.scalar(
           select(func.count())
           .select_from(Password_Reset_Token)
           .where(Password_Reset_Token.revoked_at.is_not(None))
        )
        
        user_count = await session.scalar(
            select(func.count())
            .select_from(User_Credential)
            .where(User_Credential.email==email)
        )

    assert response.status_code == 200
    assert revoke_token_count == 0
    assert reset_token_count == 0
    assert user_count == 0  
    print(response.json())  
        

@pytest.mark.parametrize(
    "token_state",
    ["random","used","revoked","expired"])
async def test_password_reset_request_with_invalid_token_states(
    client,
    test_session_factory,
    created_password_reset_data:Callable[...,Awaitable[CreatedPasswordResetData]],
    token_state   
):
    """Geçersiz reset tokenlarının şifreyi ve mevcut oturumu değiştirmediğini doğrular."""
    data = await created_password_reset_data()

    user_id = data["user_id"]
    reset_token = data["reset_token"]

    login_response = await client.post(
        "/api/auth/login",
        json={
            "email":"login-test@example.com",
            "password":"P@ssw0rd!"
        }
    )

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
  
    assert login_response.status_code == 200
    assert session_count == 1
    assert jti_count == 2

    if token_state == "random":
        token = create_random_token()
    else:
        token = reset_token    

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
                update(Password_Reset_Token)
                .where(Password_Reset_Token.user_id == user_id)
                .values(**values)
            )

    response = await client.post(
        "/api/auth/reset-password",
        json={"password": "nEwP@ssw0rd!", "token": token},
    )

    async with test_session_factory() as session:
        active_session_count = await session.scalar(
            select(func.count())
            .select_from(Session)
            .where(
                Session.user_id == user_id,
                Session.is_revoked.is_(False)
            )
        )
      
        session_access_jti = await session.scalar(
           select(Session_Token_Jtis.jti)
           .where(
               Session_Token_Jtis.session_id == session_id,
               Session_Token_Jtis.token_type == "access" 
               )
        )

        blacklist_count = await session.scalar(
            select(func.count())
            .select_from(Token_Blacklist)
            .where(Token_Blacklist.jti == session_access_jti)
        ) 

    print(response.json())
    assert response.status_code == 400
    assert active_session_count == 1
    assert blacklist_count == 0
            

async def test_concurrent_password_reset_request(
    client,
    test_session_factory,
    created_user_data:Callable[...,Awaitable[CretedUserData]]
):
    data = await created_user_data()

    user_id = data["user_id"]
    email = data["email"]

    
    async def password_reset_request():
        return await client.post("/api/auth/forgot-password",json={"email":email})

    responses = await asyncio.gather(
        password_reset_request(),
        password_reset_request(),
        password_reset_request(),
        return_exceptions=True
    )

    async with test_session_factory() as session:
       total_reset_token_count = await session.scalar(
           select(func.count())
           .select_from(Password_Reset_Token)
           .where(Password_Reset_Token.user_id == user_id)
       )    

       active_reset_token_count = await session.scalar(
           select(func.count())
           .select_from(Password_Reset_Token)
           .where(
               Password_Reset_Token.user_id == user_id,
               Password_Reset_Token.revoked_at.is_(None)
           )
       )
  
    assert [response.status_code for response  in responses] == [200,200,200] # type:ignore
    assert total_reset_token_count == 1
    assert active_reset_token_count == 1




async def test_concurrent_password_reset(
  client,
  test_session_factory,
  created_password_reset_data:Callable[...,Awaitable[CreatedPasswordResetData]],
):
    data = await created_password_reset_data()

    user_id = data["user_id"]
    reset_token = data["reset_token"]

    async def password_reset_request():
        return await client.post(
            "/api/auth/reset-password",
            json={"token":reset_token,"password":"nEwP@ssw0rd!"})
    
    responses = await asyncio.gather(
        password_reset_request(),
        password_reset_request(),
        password_reset_request(),
        return_exceptions=True
    )

    async with test_session_factory() as session:
        used_token_count = await session.scalar(
            select(func.count())
            .select_from(Password_Reset_Token)
            .where(
                Password_Reset_Token.user_id == user_id,
                Password_Reset_Token.used_at.is_not(None)
            )
        )

    assert [response.status_code for response in responses] == [200,400,400] # type:ignore
    assert used_token_count == 1











    