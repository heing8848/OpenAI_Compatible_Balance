import hmac
from typing import Optional

from fastapi import Header, HTTPException

from app.config.config import settings
from app.log.logger import get_security_logger

logger = get_security_logger()


def verify_auth_token(token: str) -> bool:
    """
    Verifies the auth token in a secure way to prevent timing attacks.
    """
    if not token or not settings.AUTH_TOKEN:
        return False
    return hmac.compare_digest(token, settings.AUTH_TOKEN)


class SecurityService:

    def _is_token_valid(self, token: Optional[str]) -> bool:
        """
        Checks if a token is either the AUTH_TOKEN or in the ALLOWED_TOKENS list.
        Uses a secure comparison for the AUTH_TOKEN.
        """
        if token is None:
            return False

        # Avoid timing attacks on the AUTH_TOKEN.
        # The `in` operator for the list is not constant time, but this is an accepted tradeoff.
        auth_token_match = hmac.compare_digest(token, settings.AUTH_TOKEN)
        allowed_token_match = token in settings.ALLOWED_TOKENS

        return auth_token_match or allowed_token_match

    async def verify_key(self, key: str):
        if not self._is_token_valid(key):
            logger.error("Invalid key")
            raise HTTPException(status_code=401, detail="Invalid key")
        return key

    async def verify_authorization(
        self, authorization: Optional[str] = Header(None)
    ) -> str:
        if not authorization:
            logger.error("Missing Authorization header")
            raise HTTPException(status_code=401, detail="Missing Authorization header")

        if not authorization.startswith("Bearer "):
            logger.error("Invalid Authorization header format")
            raise HTTPException(
                status_code=401, detail="Invalid Authorization header format"
            )

        token = authorization.replace("Bearer ", "")
        if not self._is_token_valid(token):
            logger.error("Invalid token")
            raise HTTPException(status_code=401, detail="Invalid token")

        return token

    async def verify_goog_api_key(
        self, x_goog_api_key: Optional[str] = Header(None)
    ) -> str:
        """验证Google API Key"""
        if not x_goog_api_key:
            logger.error("Missing x-goog-api-key header")
            raise HTTPException(status_code=401, detail="Missing x-goog-api-key header")

        if not self._is_token_valid(x_goog_api_key):
            logger.error("Invalid x-goog-api-key")
            raise HTTPException(status_code=401, detail="Invalid x-goog-api-key")

        return x_goog_api_key

    async def verify_auth_token(
        self, authorization: Optional[str] = Header(None)
    ) -> str:
        if not authorization:
            logger.error("Missing auth_token header")
            raise HTTPException(status_code=401, detail="Missing auth_token header")
        token = authorization.replace("Bearer ", "")
        # This endpoint specifically checks for the AUTH_TOKEN
        if not hmac.compare_digest(token, settings.AUTH_TOKEN):
            logger.error("Invalid auth_token")
            raise HTTPException(status_code=401, detail="Invalid auth_token")

        return token

    async def verify_key_or_goog_api_key(
        self, key: Optional[str] = None , x_goog_api_key: Optional[str] = Header(None)
    ) -> str:
        """验证URL中的key或请求头中的x-goog-api-key"""
        if self._is_token_valid(key):
            return key

        # At this point, key is either not provided or is invalid.
        if not x_goog_api_key:
            logger.error("Invalid key and missing x-goog-api-key header")
            raise HTTPException(status_code=401, detail="Invalid key and missing x-goog-api-key header")

        if not self._is_token_valid(x_goog_api_key):
            logger.error("Invalid key and invalid x-goog-api-key")
            raise HTTPException(status_code=401, detail="Invalid key and invalid x-goog-api-key")

        return x_goog_api_key
