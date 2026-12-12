import asyncio
import pytest
from sqlalchemy import delete, func, select,update
from src.database.models.models import Session,Session_Token_Jtis,Token_Blacklist
from collections.abc import Awaitable, Callable
from conftest import LoggedInUserData


pytestmark = pytest.mark.anyio


async def test_successfull_logout(
    client,
    logged_in_user_data:Callable[...,Awaitable[LoggedInUserData]],
    test_session_factory,
    ):

    data = await logged_in_user_data()
    user_id = data["user_id"]
    access_token = data["access_token"]

    session_access_jti = ""

    try:
        response = await client.post(
            "/api/auth/logout",
            headers={"Authorization": f"Bearer {access_token}"}
        )

        async with test_session_factory() as session:
            session_id = await session.scalar(
                select(Session.id)
                .where(Session.user_id == user_id)
            )

            revoke_session_count = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(True)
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

            blacklist_count = await session.scalar(
                select(func.count())
                .select_from(Token_Blacklist)
                .where(Token_Blacklist.jti == access_jti)
            )

        assert response.status_code == 200 
        assert revoke_session_count == 1
        assert blacklist_count == 1

    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti == session_access_jti)
            )


async def test_concurrent_logut_with_same_access_token(
    client,
    test_session_factory,
    logged_in_user_data:Callable[...,Awaitable[LoggedInUserData]]    
):   
    """
     3 concurrent logut request with same access_token
     The expected behavior is only one request must be successful.
     Other 2 requests are must be rejected

    """
    data = await logged_in_user_data()

    user_id = data["user_id"] 
    access_token = data["access_token"]

    session_access_jti = ""
    
    try:
        async def logout_request():
           return await client.post(
               "/api/auth/logout",
                headers={"Authorization": f"Bearer {access_token}"}
           )

        responses = await asyncio.gather(
            logout_request(),
            logout_request(),
            logout_request(),
            return_exceptions=True
        )  

        async with test_session_factory() as session:
            session_id = await session.scalar(
                select(Session.id)
                .where(Session.user_id == user_id)
            )

            revoke_session_count = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(True)
                )
            )

            access_jti = await session.scalar(
                select(Session_Token_Jtis.jti)
                .where(
                    Session_Token_Jtis.session_id==session_id,
                    Session_Token_Jtis.token_type=="access"
                )
            ) 

            session_access_jti = access_jti 

            blacklist_count = await session.scalar(
                select(func.count())
                .select_from(Token_Blacklist)
                .where(Token_Blacklist.jti == access_jti)
            )

        assert [response.status_code for response in responses]  == [200,401,401]# type: ignore
        assert revoke_session_count == 1
        assert blacklist_count == 1 
         
        for response in responses:
           if not isinstance(response,BaseException):
             print(response.json())
        
    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti == session_access_jti)
            )







