import asyncio
import pytest
from sqlalchemy import delete, func, select,update
from sqlalchemy.ext.asyncio import async_sessionmaker,AsyncSession
from src.database.models.models import Session_Token_Jtis,Session

pytestmark = pytest.mark.anyio


async def test_successful_refresh(client,refresh_data,test_session_factory):
    user_id  = await refresh_data()

    async with test_session_factory() as session:
        session_id = await session.scalar(
            select(Session.id)
            .where(Session.user_id == user_id)
        )

        result = await session.scalars(
          select(Session_Token_Jtis.jti)
          .where(Session_Token_Jtis.session_id == session_id)   
        )

        sessions_old_jtis = set(result.all())

        # * İstek atılmadan önce oturumun eski refresh jtisi
        sessions_old_refresh_jti = await session.scalar(
            select(Session.refresh_token_jti)
            .where(
                Session.user_id == user_id)
        )

    
    response = await client.post("/api/auth/refresh")

    assert response.status_code == 200

    async with test_session_factory() as session:
        used_refresh_jti_count = await session.scalar(
           select(func.count())
           .select_from(Session_Token_Jtis)
           .where(
               Session_Token_Jtis.token_type=="refresh",
               Session_Token_Jtis.used_at.is_not(None)
           )
        )

        active_refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.token_type=="refresh",
                Session_Token_Jtis.used_at.is_(None)
            )
        )

        # * İstek atıldıktan sonra oturumun yeni refresh jtisi 
        sessions_new_refresh_jti = await session.scalar(
            select(Session.refresh_token_jti)
            .where(
                Session.user_id == user_id)
        )

        new_result = await session.scalars(
            select(Session_Token_Jtis.jti)
            .where(Session_Token_Jtis.session_id == session_id)   
        )

        sessions_new_jtis =  set(new_result.all())

        added_jtis = sessions_new_jtis - sessions_old_jtis


    assert used_refresh_jti_count == 1
    assert active_refresh_jti_count == 1
    assert sessions_old_refresh_jti != sessions_new_refresh_jti
    assert len(added_jtis) == 2