from sqlalchemy.ext.asyncio import AsyncSession
from fastapi import status,Request,BackgroundTasks
from src.database.models.models import Session_Token_Jtis,Token_Blacklist,Email_Verification_Token
from fastapi.exceptions import HTTPException
from src.core.decorators import handle_service_errors
from .schemas import Register_Request,Login_Request
from .repository import (
   find_user_by_phone_number,
   find_user_by_email,
   create_user,
   revoke_sessions,
   create_session,add_blacklist,
   get_active_session,
   get_revoke_sessions_ids,
   get_revoke_sessions_access_token,
   create_session_token_jti,
   get_jti_from_blacklist,
   get_refresh_jti,
   get_access_token_by_jti,
   get_active_access_token_jti,
   is_user_active,
   lock_user_for_update
)
from src.core.security import (
    hash_password_async,
    verify_password_async,
    create_access_token,
    create_refresh_token,
    create_random_token,
    )
from datetime import datetime,timezone,timedelta
from src.core.config import settings
from typing import Any
from .email_verification.repository import revoke_user_email_verification_tokens
from secrets import token_urlsafe
from hashlib import sha256
from src.email.service import send_email
from uuid import UUID
from time import perf_counter


@handle_service_errors
async def register_user(
    form_data:Register_Request,
    session:AsyncSession,
    background_tasks:BackgroundTasks,
    ):

    async with session.begin():
      user_credential_by_email = await find_user_by_email(form_data.email,session,)
      
      if user_credential_by_email :
          raise HTTPException(
             status_code=status.HTTP_409_CONFLICT,
             detail="Bu e-posta adresi zaten kullanımda."
       ) 
       
      if form_data.phone_number:  
        user_credential_by_phone_number = await find_user_by_phone_number(
           form_data.phone_number,
           session
        )

        if user_credential_by_phone_number:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Bu telefon numarası zaten kullanımda."  
        )
              
    hashed_password = await hash_password_async(form_data.password)

    user_dict = form_data.model_dump(include={"name","surname","age"})

    credential_dict = form_data.model_dump(include={"email","phone_number"})

    credential_dict["password_hash"] = hashed_password   

    async with session.begin():
       # * Kullanıcı kayıt oldu.Eposta doğrulama bağlantısı hazırlanıyor.
       user = await create_user(user_dict,credential_dict,session)
       user_id = user.id
       # * Geçerli olanların iptali 
       await revoke_user_email_verification_tokens(session,user_id)

       now = datetime.now(timezone.utc)
       
       verification_token = token_urlsafe(32)
       hashed_verification_token = sha256(verification_token.encode("utf-8")).hexdigest()

       session.add(
           Email_Verification_Token(
               user_id=user_id,
               verification_token_hash=hashed_verification_token,
               expires_at=now + timedelta(minutes=settings.EMAIL_VERIFICATION_EXPIRE_MINUTES)
           )
        )

    frontend_base_url = settings.FRONTEND_BASE_URL.rstrip("/")
    verification_link = f"{frontend_base_url}/auth/verify-email?token={verification_token}"
    background_tasks.add_task(
        send_email,
        subject="Eposta Doğrulama Talebi",
        email_to=[form_data.email],
        template_name="email_verification.html",
        template_body={"email":form_data.email,"link":verification_link}
    )   

    return {
        "message": "Kayıt başarılı.",
        "detail": "Hesabınızı etkinleştirmek için e-posta adresinize gönderdiğimiz doğrulama bağlantısını kullanın."
    }


@handle_service_errors
async def user_login(form_data:Login_Request,req:Request,session:AsyncSession):
    # * Transaction sorgudan önce başlar; sorgu önce çalışırsa SQLAlchemy autobegin
    # * yapar ve ardından session.begin() çağrısı zaten başlamış transaction hatası verir.
    
    # * Reading Phase
    async with session.begin():
       user_credential = await find_user_by_email(form_data.email,session)
       
       if not user_credential:
          DUMMY_HASH =  "$argon2id$v=19$m=65536,t=3,p=4$7GEUgijIjeObAsdIlLnNQg$9qGU5ErREUpoIqtFf23xN7M9Si1VxUxOvypvw9xbIH8"
          await verify_password_async(form_data.password,DUMMY_HASH)   
          raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Hatalı eposta veya şifre"
       )

       user_id = user_credential.user_id
       password_hash = user_credential.password_hash
       
    is_match = await verify_password_async(form_data.password,password_hash)
    if not is_match:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Hatalı eposta veya şifre"
    )

    if user_credential.user.is_active is False:
         raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hesabınız şu anda devre dışı bırakılmış durumda."
    )   
    
    if user_credential.user.email_verified is False:
        raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail={
            "message": "Giriş yapabilmek için e-posta adresinizi doğrulamanız gerekiyor.",
            "action": "resend_email_verification",
            "action_label": "Doğrulama e-postasını yeniden gönder",
        } 
    )
         
       
    # * Writing Phase
    async with session.begin():
        # * Başarılı login'in tüm DB değişiklikleri aynı transaction içinde yapılır.
        now=datetime.now(timezone.utc)
        
        await lock_user_for_update(session,user_id)
        
        is_active = await is_user_active(user_id,session)  
        
        if is_active is not True:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Hesabınız şu anda devre dışı bırakılmış durumda."
            )
        
        await revoke_sessions(session,user_id)
        revoke_session_ids = await get_revoke_sessions_ids(session,user_id)
        live_access_rows = await get_revoke_sessions_access_token(session,revoke_session_ids)

        live_access_jtis = [ token_row.jti for token_row in live_access_rows]
 
        blacklisted_jtis = set(await get_jti_from_blacklist(session,live_access_jtis))

        for access_row in live_access_rows:
            if access_row.jti not in blacklisted_jtis:
                blacklist_dict = {
                "jti": access_row.jti,
                "revoked_at": now,
                "expires_at": access_row.expires_at
                }
                await add_blacklist(session,blacklist_dict)

        # * Yeni oturum ve tokenlar; transaction sonunda birlikte kaydedilir.
        refresh_jti = create_random_token()
        access_jti = create_random_token()
        access_token = create_access_token(str(user_id),access_jti)
        refresh_token = create_refresh_token(str(user_id),refresh_jti)

        session_dict = {
            "user_id":user_id,
            "refresh_token_jti": refresh_jti,
            "device_info": req.headers.get("user-agent", "unknown"),
            "ip_address": req.client.host if req.client else "unknown",
            "expires_at": now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        }

        user_session = await create_session(session,session_dict)
        session_id = user_session.id

        access_jti_dict = {
            "jti":access_jti,
            "session_id":session_id,
            "token_type":"access",
            "expires_at":now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
        }

        refresh_jti_dict = {
            "jti":refresh_jti,
            "session_id":session_id,
            "token_type":"refresh",
            "expires_at":now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
        }

        await create_session_token_jti(
            session,
            access_jti_dict,
            refresh_jti_dict,
        )

    # * begin bloğundan normal çıkış commit edildi; tokenları endpoint'e dön.
    return {"access_token":access_token,"refresh_token":refresh_token}


@handle_service_errors
async def refresh_tokens(session:AsyncSession,jti:str,user_id:UUID):
  replay_detected = False
  session_detected = False
  session_refresh_token_detected = False
 

  now=datetime.now(timezone.utc)

  async with session.begin():
      await lock_user_for_update(session,user_id)

      is_active = await is_user_active(user_id,session) 
       
      if is_active is not True:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Hesabınız şu anda devre dışı bırakılmış durumda."
        )
      
      active_session = await get_active_session(session,jti=jti,user_id=user_id)
      session_refresh_token = await get_refresh_jti(session,jti)

      # * Kullanılmış eski refresh token tekrar geldiyse, bağlı olduğu oturumu kapat.
      # * Bu, saldırganın rotation sırasında aldığı yeni refresh token'ı da geçersiz kılar.
      if active_session is None:
        if session_refresh_token and session_refresh_token.used_at:
            # * Tekrar kullanılmaya çalışılan refresh jtiye ait oturum.
            replayed_session = session_refresh_token.session

            # * Eski/revoke edilmiş bir oturumun tokenı yeni oturumu etkilememeli.
            if replayed_session and not replayed_session.is_revoked:
                replay_detected = True
                replayed_session.is_revoked = True

                live_access_rows = [
                    token_row for token_row in replayed_session.session_jtis
                    if token_row.token_type == "access" and token_row.expires_at > now
                ]

                live_access_jtis = [ token_row.jti for token_row in live_access_rows]
                
                already_blacklisted = set(
                    await get_jti_from_blacklist(session, live_access_jtis)
                ) if live_access_jtis else set()
                
                # * Oturumun token geçmişini revoke olarak işaretle; access JTI'lerini
                # * yalnızca blacklist'te yoklarsa ekle (JTI blacklist'te primary key).
                for token_row in replayed_session.session_jtis:
                    token_row.revoked_at = now

                for token_row in live_access_rows:
                    if token_row.jti not in already_blacklisted:
                        session.add(Token_Blacklist(
                            jti=token_row.jti,
                            revoked_at=now,
                            expires_at=token_row.expires_at,
                        ))

      elif not session_refresh_token :  
        # *  Aktif oturum bulunduysa JTI geçmiş kaydı da olmalı ve ilk kullanım olmalı.
        session_refresh_token_detected = False
           
      elif session_refresh_token.used_at:  
          replay_detected = True
          # * Tutarsız durumda da aynı oturumun token ailesini güvenli biçimde kapat.
          active_session.is_revoked = True
          for token_row in active_session.session_jtis:
              token_row.revoked_at = now
          access_rows = [
              token_row for token_row in active_session.session_jtis
              if token_row.token_type == "access" and token_row.expires_at > now
          ]
          existing = set(await get_jti_from_blacklist(
              session, [token_row.jti for token_row in access_rows]
          )) if access_rows else set()
          for token_row in access_rows:
            if token_row.jti not in existing:
                session.add(Token_Blacklist(
                    jti=token_row.jti,
                    revoked_at=now,
                    expires_at=token_row.expires_at,
                ))
      
      else:
       replay_detected = False  
       session_detected = True 
       session_refresh_token_detected = True

       refresh_jti = create_random_token()
       access_jti = create_random_token()
       access_token = create_access_token(str(user_id),access_jti)
       refresh_token = create_refresh_token(str(user_id),refresh_jti)

       # * Eski refresh JTI geçmişte kalır (used_at dolar); oturum yeni JTI'ye geçer.
       session_refresh_token.used_at = now
       active_session.refresh_token_jti = refresh_jti # * mevcut oturumdaki refresh jti değişti
       active_session.expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
       active_session.updated_at = now

        # *  Yeni access ve refresh JTI'lerini aynı oturumun geçmişine ekle.
       access_jti_dict = {
        "jti":access_jti,
        "session_id":active_session.id,
        "token_type":"access",
        "expires_at":now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
       } 

       refresh_jti_dict = {
         "jti":refresh_jti,
         "session_id":active_session.id,
         "token_type":"refresh",
         "expires_at":now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
        } 
       
       await create_session_token_jti(session,access_jti_dict,refresh_jti_dict)

  
  # * Exceptionlar transaction dışında alındı
  if replay_detected:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Daha önce kullanılmış refresh token tespit edildi. Lütfen tekrar giriş yapın."
        )   

  if session_detected is False:
       raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Aktif oturum bulunamadı.Oturumunuzun süresi dolmuş veya çıkış yapılmış.Lütfen tekrar giriş yapın."
        )
 
  if session_refresh_token_detected is False:
       raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token oturum kaydı bulunamadı. Lütfen tekrar giriş yapın."
        )    


  
  return {"access_token": access_token, "refresh_token": refresh_token}
    

@handle_service_errors
async def user_logout(session:AsyncSession,payload:dict[str,Any]):
    
    access_jti = payload["jti"] 
    expires = payload["exp"] 
    user_id = payload["sub"]
    
    async with session.begin() :
       await lock_user_for_update(session,user_id)

       access_token_jti = await get_access_token_by_jti(access_jti,session)
       
       if access_token_jti :
           raise HTTPException(
               status_code=status.HTTP_401_UNAUTHORIZED,
               detail="Oturumunuz zaten kapalıdır.Lütfen tekrar giriş yapınız."
       )
    

       active_token = await get_active_access_token_jti(access_jti,user_id,session)
    
       if not active_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Aktif oturum bulunamadı.Oturumunuzun süresi dolmuş veya çıkış yapılmış.Lütfen tekrar giriş yapın."
        )

       active_session = active_token.session
       active_session.is_revoked = True
    
       now = datetime.now(timezone.utc)

       expires_at = datetime.fromtimestamp(expires, tz=timezone.utc)
    
       blacklist_dict = {
        "jti" : access_jti,
        "revoked_at":now,
        "expires_at":expires_at
        }

       await add_blacklist(session,blacklist_dict)

    return {"message":"Çıkış başarılı"}
         
