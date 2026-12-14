import asyncio
import pytest
from sqlalchemy import delete, func, select,update
from sqlalchemy.ext.asyncio import async_sessionmaker,AsyncSession
from src.database.models.models import Session_Token_Jtis,Session,User,Token_Blacklist
from src.core.security import create_refresh_token,create_random_token
from datetime import datetime,timezone,timedelta
from collections.abc import Awaitable, Callable
from conftest import LoggedInUserData


pytestmark = pytest.mark.anyio


async def test_successful_refresh(
    client,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
    test_session_factory,
):
    data = await logged_in_user_data()
    user_id = data["user_id"]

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
               Session_Token_Jtis.session_id == session_id,
               Session_Token_Jtis.token_type=="refresh",
               Session_Token_Jtis.used_at.is_not(None)
           )
        )

        active_refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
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



async def test_passive_account_refresh(
    client,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
    test_session_factory,
):
    data = await logged_in_user_data()
    user_id = data["user_id"]
    

    async with test_session_factory.begin() as session:
        await session.execute(
            update(User)
            .where(User.id == user_id)
            .values(is_active=False)
        )
     
    async with test_session_factory() as session:
        # * İstek atılmadan önce oturumun refresh jtisi
        sessions_refresh_jti_before_req = await session.scalar(
            select(Session.refresh_token_jti)
            .where(Session.user_id == user_id)
        )


    response = await client.post("/api/auth/refresh")

    assert response.status_code == 403

    async with test_session_factory() as session:
        # * İstek atıldıktan sonra oturumun refresh jtisi 
        sessions_refresh_jti_after_req = await session.scalar(
            select(Session.refresh_token_jti)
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

        used_refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
                Session_Token_Jtis.token_type=="refresh",
                Session_Token_Jtis.used_at.is_not(None)
            )
        )
 
    assert sessions_refresh_jti_before_req == sessions_refresh_jti_after_req
    assert jti_count == 2  
    assert used_refresh_jti_count == 0  



async def test_revoke_account_refresh(
    client,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
    test_session_factory,
):
    data = await logged_in_user_data()
    user_id = data["user_id"]
    

    async with test_session_factory.begin() as session:
        await session.execute(
            update(Session)
            .where(Session.user_id == user_id)
            .values(is_revoked=True)
    ) 

    async with test_session_factory() as session:
        # * İstek atılmadan önce oturumun refresh jtisi
        sessions_refresh_jti_before_req = await session.scalar(
            select(Session.refresh_token_jti)
            .where(Session.user_id == user_id)
        )
        
    response = await client.post("/api/auth/refresh")

    assert response.status_code == 401   

    async with test_session_factory() as session:

        # * İstek atıldıktan sonra oturumun refresh jtisi 
        sessions_refresh_jti_after_req = await session.scalar(
            select(Session.refresh_token_jti)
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
    
        used_refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
                Session_Token_Jtis.token_type=="refresh",
                Session_Token_Jtis.used_at.is_not(None)
            )
        )
     
    assert sessions_refresh_jti_before_req == sessions_refresh_jti_after_req
    assert jti_count == 2  
    assert used_refresh_jti_count == 0  
     


async def test_reuse_refresh_token(
    client,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
    test_session_factory,
):
    data = await logged_in_user_data()

    user_id = data["user_id"]
    

    url="/api/auth/refresh"

    sessions_access_jtis:list[str]=[]

    try:
       old_refresh_token:str = data["refresh_token"]
       
       # * Successful refresh request to reuse refresh token
       succes_response = await client.post(url)

       assert succes_response.status_code == 200
      
       response = await client.post(url,cookies={"refresh_token": old_refresh_token},)
      
       assert response.status_code == 401 
      
       async with test_session_factory()  as session:
        revoke_session_count = await session.scalar(
            select(func.count())
            .select_from(Session)
            .where(Session.is_revoked.is_(True))  
        )  

        session_id = await session.scalar(
            select(Session.id)
            .where(Session.user_id == user_id)
        )  

        revoke_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
                Session_Token_Jtis.revoked_at.is_not(None)
                )
        )

        result = await session.scalars(
            select(Session_Token_Jtis.jti)
            .where(
                Session_Token_Jtis.token_type == "access",
                Session_Token_Jtis.session_id == session_id,
            )
        ) 

        access_jtis = result.all()

        sessions_access_jtis = access_jtis
        
        blacklist_count = await session.scalar(
            select(func.count())
            .select_from(Token_Blacklist)
            .where(Token_Blacklist.jti.in_(access_jtis))
        )
      
       assert revoke_session_count == 1    
       assert revoke_jti_count == 4
       assert blacklist_count == 2

    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti.in_(sessions_access_jtis))
            ) 



async def test_refresh_rejects_token_without_jti_history(
 client,
 test_session_factory,
 logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
):  
    """
    Geçerli imzalı refresh token gönderilir ama 
    jti session_token_jtis ve session tablosunda bulunamaz
    """ 
    data = await logged_in_user_data()
    user_id = data["user_id"]

    refresh_jti = create_random_token()

    refresh_token = create_refresh_token(str(user_id),refresh_jti)

    async with test_session_factory() as session:
        # * İstek atılmadan önce oturumun refresh jtisi
        sessions_refresh_jti_before_req = await session.scalar(
            select(Session.refresh_token_jti)
            .where(Session.user_id == user_id)
        )

    response = await client.post(
        "/api/auth/refresh",
        cookies={"refresh_token":refresh_token}
    )

    assert response.status_code == 401

    async with test_session_factory() as session:
        sessions_refresh_jti_after_req = await session.scalar(
            select(Session.refresh_token_jti)
            .where(Session.user_id == user_id)
        )

        session_id = await session.scalar(
            select(Session.id)
            .where(Session.user_id == user_id, ))

        # * Oluşturduğumuz jti ile oturumun bulunamadığının doğrulaması. 
        session_count = await session.scalar(
           select(func.count())
           .select_from(Session)
           .where(
               Session.user_id == user_id,
               Session.refresh_token_jti == refresh_jti,
            )
        )

        # * Geçmiş kayıtta oluşturduğumuz jti ile kaydın olmadığının doğrulaması
        refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
                Session_Token_Jtis.jti == refresh_jti,
                Session_Token_Jtis.token_type == "refresh"
                )
            )
            
        used_refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
                Session_Token_Jtis.token_type=="refresh",
                Session_Token_Jtis.used_at.is_not(None)
            )
        )

        total_jti = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(Session_Token_Jtis.session_id == session_id)
        )

    assert sessions_refresh_jti_before_req == sessions_refresh_jti_after_req
    assert session_count == 0
    assert refresh_jti_count == 0
    assert used_refresh_jti_count == 0
    assert total_jti == 2



async def test_concurrent_refresh(
    client,
    test_session_factory,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
):
    data = await logged_in_user_data()
    user_id = data["user_id"]

    sessions_access_jtis:list[str]=[]
    
    old_refresh_token:str = data["refresh_token"]

    async with test_session_factory() as session:
        session_id = await session.scalar(
            select(Session.id)
            .where(Session.user_id == user_id)
        ) 

        result_for_old_jtis = await session.scalars(
            select(Session_Token_Jtis.jti)
             .where(Session_Token_Jtis.session_id == session_id)
        )

        old_jtis = set(result_for_old_jtis.all())

    async def refresh_request():
        return await  client.post("/api/auth/refresh",cookies={"refresh_token":old_refresh_token})

    try:
        responses = await asyncio.gather(
            refresh_request(),
            refresh_request(),
            refresh_request(),
            return_exceptions=True
        )

        assert [response.status_code for response in responses]  == [200,401,401]# type: ignore

        async with test_session_factory() as session:
            # * İsteklerden birinin başarılı olduğunu doğrulama
            total_jti_count = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(Session_Token_Jtis.session_id == session_id)
            )

            result_for_new_jtis = await session.scalars(
                select(Session_Token_Jtis.jti)
                .where(Session_Token_Jtis.session_id == session_id)
            )

            new_jtis = set(result_for_new_jtis.all())

            adedd_jtis = new_jtis - old_jtis

            # * Diğer istekler başarısız olacak.Yeniden kullanım tespit edilecek. 
            revoke_session_count = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(Session.is_revoked.is_(True))  
            )

            revoke_jti_count = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(
                    Session_Token_Jtis.session_id == session_id,
                    Session_Token_Jtis.revoked_at.is_not(None)
                )
            )

            used_refresh_jti_count = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(
                    Session_Token_Jtis.session_id == session_id,
                    Session_Token_Jtis.token_type=="refresh",
                    Session_Token_Jtis.used_at.is_not(None)
                )
            )

            result_for_access_jtis = await session.scalars(
                select(Session_Token_Jtis.jti)
                .where(
                    Session_Token_Jtis.session_id == session_id,
                    Session_Token_Jtis.token_type == "access"
                )
            )

            access_jtis = result_for_access_jtis.all()

            sessions_access_jtis = access_jtis

            blacklist_count = await session.scalar(
                select(func.count())
                .select_from(Token_Blacklist)
                .where(Token_Blacklist.jti.in_(access_jtis))
            )
        
        assert total_jti_count == 4
        assert len(adedd_jtis) == 2
        assert revoke_session_count == 1
        assert revoke_jti_count == 4
        assert used_refresh_jti_count == 1 
        assert blacklist_count == 2

    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti.in_(sessions_access_jtis))
            ) 
        


async def test_reused_refresh_token_from_revoked_session_does_not_revoke_new_session(
 client,
 test_session_factory,
 logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
):

    data = await logged_in_user_data()
    user_id = data["user_id"]

    url = "/api/auth/refresh"

    revoke_sessions_access_jti_list : list[str] = []

    refresh_token = data["refresh_token"]

    try:
       refresh_response = await client.post(url)

       async with test_session_factory() as session:
            old_session_id = await session.scalar(
                select(Session.id)
                .where(Session.user_id == user_id)
            )
    
            total_jti_count =  await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(Session_Token_Jtis.session_id == old_session_id)
            )
    
            used_refresh_jti_count = await session.scalar(
               select(func.count())
               .select_from(Session_Token_Jtis)
               .where(
                   Session_Token_Jtis.session_id == old_session_id,
                   Session_Token_Jtis.token_type == "refresh",
                   Session_Token_Jtis.used_at.is_not(None)
                )
            )

       assert refresh_response.status_code == 200
       assert total_jti_count == 4
       assert used_refresh_jti_count == 1

       form_data = {
            "email":"login-test@example.com",
            "password":"P@ssw0rd!" 
        }
       
       login_response = await client.post("/api/auth/login",json=form_data)

       async with test_session_factory() as session:
            revoke_session_count = await session.scalar(
                 select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(True)
                )
            )
             
            active_session_count_before_replay = await session.scalar(
                 select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(False)
                )
            )
            
       assert login_response.status_code == 200
       assert active_session_count_before_replay == 1
       assert revoke_session_count == 1
       
   
       rejected_refresh_response = await client.post(
           url,
           cookies={"refresh_token":refresh_token}
       )

       async with test_session_factory() as session:   
            active_session_count_after_replay = await session.scalar(
                select(func.count())
                .select_from(Session)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(False)
                )
            )

            result_for_revoke_session_access_jtis = await session.scalars(
                select(Session_Token_Jtis.jti)
                .where(
                    Session_Token_Jtis.session_id == old_session_id,
                    Session_Token_Jtis.token_type == "access"
                )
           )  
            
            revoke_session_access_jtis = result_for_revoke_session_access_jtis.all()
            revoke_sessions_access_jti_list = revoke_session_access_jtis

            active_session_id = await session.scalar(
                select(Session.id)
                .where(
                    Session.user_id == user_id,
                    Session.is_revoked.is_(False)
                )
            )
             
            blacklist_count_for_revoke_session = await session.scalar(
                select(func.count())
                .select_from(Token_Blacklist)
                .where(Token_Blacklist.jti.in_(revoke_session_access_jtis))
            )
            
            active_session_access_jti = await session.scalar(
                select(Session_Token_Jtis.jti)
                .where(
                    Session_Token_Jtis.session_id == active_session_id,
                    Session_Token_Jtis.token_type == "access"
                )
            )

            blacklist_count_for_active_session = await session.scalar(
                select(func.count())
                .select_from(Token_Blacklist)
                .where(Token_Blacklist.jti == active_session_access_jti)
            )
   
       assert rejected_refresh_response.status_code == 401
       # * Eski kullanılmış refresh token'ın yeni oturumu etkilemediğinin doğrulamaları
       assert blacklist_count_for_active_session == 0
       assert active_session_count_after_replay == 1
       assert blacklist_count_for_revoke_session == 2 # * Bu tokenler içinci oturum açılıncda blackliste eklendi.Refreh tokenın yeniden kullanımında değil.
    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti.in_(revoke_sessions_access_jti_list))
            )



async def test_refresh_rejects_expired_session(
    client,
    test_session_factory,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
):
    data = await logged_in_user_data()
    user_id = data["user_id"]

    now = datetime.now(timezone.utc)

    one_day_before = now - timedelta(days=1)

    async with test_session_factory() as session:
        session_refresh_jti_before_req = await session.scalar(
            select(Session.refresh_token_jti)
            .where(Session.user_id == user_id)
        )

        session_id = await session.scalar(
            select(Session.id)
            .where(Session.user_id == user_id)
        )
    
    async with test_session_factory.begin() as session:
        await session.execute(
            update(Session)
            .where(Session.user_id == user_id)
            .values(expires_at=one_day_before)
        )

        await session.execute(
            update(Session_Token_Jtis)
            .where(Session_Token_Jtis.session_id == session_id)
            .values(expires_at=one_day_before)
        )  
   
    response = await client.post("/api/auth/refresh")

    async with test_session_factory() as session:
        session_refresh_jti_after_req = await session.scalar(
            select(Session.refresh_token_jti)
            .where(Session.user_id == user_id)
        )

        total_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id
            )
        )

        used_refresh_jti_count = await session.scalar(
            select(func.count())
            .select_from(Session_Token_Jtis)
            .where(
                Session_Token_Jtis.session_id == session_id,
                Session_Token_Jtis.token_type=="refresh",
                Session_Token_Jtis.used_at.is_not(None)
            )
        )

    assert response.status_code == 401
    assert session_refresh_jti_before_req == session_refresh_jti_after_req
    assert total_jti_count == 2
    assert used_refresh_jti_count == 0


async def test_refresh_rejects_token_after_logout(
    client,
    test_session_factory,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
): 
    data = await logged_in_user_data()

    user_id = data["user_id"]
    refresh_token = data["refresh_token"]
    access_token = data["access_token"]
    session_access_jti = ""

    try:
        # * logout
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

            session_refresh_jti_before_req = await session.scalar(
                select(Session.refresh_token_jti)
                .where(Session.user_id == user_id)
            )
            
        assert response.status_code == 200 
        assert revoke_session_count == 1
        assert blacklist_count == 1

        rejected_refresh_response = await client.post(
            "/api/auth/refresh",
            cookies={"refresh_token":refresh_token}
        ) 

        async with test_session_factory() as session:
            session_refresh_jti_after_req = await session.scalar(
                select(Session.refresh_token_jti)
                .where(Session.user_id == user_id)
            )

            total_jti_count = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(Session_Token_Jtis.session_id == session_id)
            )

            used_refresh_jti_count = await session.scalar(
                select(func.count())
                .select_from(Session_Token_Jtis)
                .where(
                    Session_Token_Jtis.session_id == session_id,
                    Session_Token_Jtis.token_type=="refresh",
                    Session_Token_Jtis.used_at.is_not(None)
                )
            )

        assert rejected_refresh_response.status_code == 401
        assert session_refresh_jti_before_req == session_refresh_jti_after_req 
        assert total_jti_count == 2
        assert used_refresh_jti_count == 0

        print(rejected_refresh_response.json())
        
    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
                delete(Token_Blacklist)
                .where(Token_Blacklist.jti == session_access_jti)
            )


async def test_protected_endpoint_rejects_access_token_after_logout(
    client,
    test_session_factory,
    logged_in_user_data: Callable[..., Awaitable[LoggedInUserData]],
):
    data = await logged_in_user_data()
    user_id = data["user_id"]
    access_token = data["access_token"] 

    session_access_jti = ""

    try:
        # * logout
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

        # * /me enpoint  
        rejected_response = await client.get(
            "/api/users/me",
            headers={"Authorization": f"Bearer {access_token}"}
        ) 

        assert rejected_response.status_code == 401
        print(rejected_response.json()) 

    finally:
        async with test_session_factory.begin() as session:
            await session.execute(
              delete(Token_Blacklist)
              .where(Token_Blacklist.jti == session_access_jti)
        )